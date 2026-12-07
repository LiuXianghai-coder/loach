//! 抓包过滤与调试日志。
//!
//! 支持 tcpdump 风格表达式的一个子集，只影响 `debug` 日志，不改变代理行为：
//!
//! - 协议：`tcp`、`udp`、`icmp`、`ip`、`ip6`
//! - 地址：`host <ip>`、`net <cidr>`，可加 `src` / `dst` 前缀
//! - 端口：`port <n>`、`portrange <a>-<b>`，可加 `src` / `dst` 前缀
//! - 域名：`domain <name>`（匹配该域名及其子域名）
//! - 进程：`process <name>`（仅 Linux，按四元组从 `/proc` 解析 PID）
//! - 应用层：`app dns|tls|http|quic|ssh`
//! - 组合：`and`、`or`、`not` 与括号
//!
//! 域名优先从报文内容提取（DNS 问题名、TLS SNI、HTTP Host），提取不到时
//! 用服务端 DNS 缓存把目的 IP 反查成域名。进程信息按流缓存，并定期刷新
//! 系统 socket 表，避免逐包扫描 `/proc`。

use std::{
    collections::HashMap,
    net::IpAddr,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use loach_common::dns::question_name;
use tokio::time::timeout;
#[cfg(not(target_os = "linux"))]
use tracing::warn;

use super::dns_cache::DnsCache;
use crate::config::{normalize_domain, parse_cidr};

/// 流级元数据的缓存时间。
const FLOW_TTL: Duration = Duration::from_secs(10);
/// 每个流最多保留的域名数。
const MAX_FLOW_DOMAINS: usize = 8;
/// 解析 `host <hostname>` 的超时时间。
const HOST_RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
/// 认为使用 DNS 的端口（含 mDNS）。
const DNS_PORTS: [u16; 2] = [53, 5353];

/// 抓包过滤层。
pub struct Capture {
    filter: Option<Filter>,
    flows: HashMap<FlowKey, FlowState>,
    processes: ProcessResolver,
    filtered: bool,
    per_packet: bool,
    /// 上一次清理过期流的时间。
    last_prune: Instant,
}

impl Capture {
    pub fn new(filter: Option<Filter>, per_packet: bool) -> Self {
        #[cfg(not(target_os = "linux"))]
        if filter.as_ref().is_some_and(Filter::needs_process) {
            warn!("capture.filter 中的 process 目前仅支持 Linux，该条件不会匹配任何包");
        }
        Self {
            filtered: filter.is_some(),
            filter,
            flows: HashMap::new(),
            processes: ProcessResolver::default(),
            per_packet,
            last_prune: Instant::now(),
        }
    }

    /// 定期删除过期的流。
    ///
    /// 过期条目只在同一五元组再次出现时才会被替换；短连接大量出现时，
    /// 如果不主动清理，`flows` 会随运行时间无限增长。
    fn prune_expired_flows(&mut self, now: Instant) {
        if now.saturating_duration_since(self.last_prune) < FLOW_TTL {
            return;
        }
        self.last_prune = now;
        self.flows.retain(|_, state| state.expires_at > now);
    }

    /// 是否配置了过滤规则。
    pub fn filtered(&self) -> bool {
        self.filtered
    }

    /// 是否对每条命中的包都输出 `debug` 日志。
    pub fn per_packet(&self) -> bool {
        self.per_packet
    }

    /// 解析一个 IP 包；未配置过滤时返回所有 TCP/UDP 包，配置后只返回命中的包。
    pub fn observe(&mut self, packet: &[u8], cache: Option<&DnsCache>) -> Option<CapturedPacket> {
        let parsed = parse_packet(packet)?;
        self.prune_expired_flows(Instant::now());
        if self.filter.is_none() && !matches!(parsed.protocol, Protocol::Tcp | Protocol::Udp) {
            return None;
        }

        let key = FlowKey::new(&parsed);
        let info = self.flow_info(key, &parsed, cache);
        let context = PacketContext {
            protocol: parsed.protocol,
            ipv6: parsed.ipv6,
            source: parsed.source,
            source_port: parsed.source_port,
            destination: parsed.destination,
            destination_port: parsed.destination_port,
            process: info.process.as_ref(),
            domains: &info.domains,
            app: info.app,
        };
        let matched = self
            .filter
            .as_ref()
            .is_none_or(|filter| filter.matches(&context));
        if !matched {
            return None;
        }

        // 只有流级元数据（进程/域名/应用层协议）变化时才值得输出 debug；
        // 同一连接上的后续数据包降为 trace，避免下载大文件时刷屏拖慢 TUN。
        let state_changed = {
            let state = self
                .flows
                .get_mut(&key)
                .expect("flow info was just inserted");
            let changed = state.log_signature.as_ref().is_none_or(|(app, domains)| {
                *app != info.app || domains.as_slice() != info.domains.as_slice()
            });
            if changed {
                state.log_signature = Some((info.app, info.domains.clone()));
            }
            changed
        };

        let (process, pid) = match info.process {
            Some(process) => (Some(process.name), Some(process.pid)),
            None => (None, None),
        };
        Some(CapturedPacket {
            state_changed,
            protocol: parsed.protocol,
            source: parsed.source,
            source_port: parsed.source_port,
            destination: parsed.destination,
            destination_port: parsed.destination_port,
            process,
            pid,
            domains: info.domains.clone(),
            app: info.app,
        })
    }

    fn flow_info(
        &mut self,
        key: FlowKey,
        parsed: &ParsedPacket<'_>,
        cache: Option<&DnsCache>,
    ) -> FlowInfo {
        let now = Instant::now();
        if self
            .flows
            .get(&key)
            .is_some_and(|state| state.expires_at <= now)
        {
            self.flows.remove(&key);
        }
        let state = self.flows.entry(key).or_insert_with(|| FlowState::new(now));

        if state.app.is_none() {
            state.app = detect_app(parsed);
        }
        if let Some(domain) = domain_from_payload(parsed, state.app) {
            if !state.domains.contains(&domain) {
                state.domains.push(domain);
            }
        }
        // 只有从报文里拿不到域名时，才用 DNS 缓存按目的 IP 反查。
        if state.domains.is_empty() {
            if let Some(cache) = cache {
                state.domains = cache.domains_for(parsed.destination);
            }
        }
        if state.domains.len() > MAX_FLOW_DOMAINS {
            state.domains.truncate(MAX_FLOW_DOMAINS);
        }

        // Linux 下只要启用了过滤就解析进程，便于日志直接看出是哪个程序；
        // 其他平台仅在表达式包含 process 时尝试（lookup 会返回 None）。
        let resolve_process = self.filtered
            && (cfg!(target_os = "linux")
                || self.filter.as_ref().is_some_and(Filter::needs_process));
        if resolve_process && !state.process_checked {
            state.process_checked = true;
            state.process = self.processes.lookup(parsed);
        }

        FlowInfo {
            process: state.process.clone(),
            domains: state.domains.clone(),
            app: state.app,
        }
    }
}

/// 命中过滤规则后用于日志的字段。
#[derive(Debug, Clone)]
pub struct CapturedPacket {
    /// 该流的进程/域名/应用层协议是否发生了首次发现或变化。
    pub state_changed: bool,
    pub protocol: Protocol,
    pub source: IpAddr,
    pub source_port: Option<u16>,
    pub destination: IpAddr,
    pub destination_port: Option<u16>,
    pub process: Option<String>,
    pub pid: Option<u32>,
    /// 该流当前可关联到的域名（DNS/SNI/Host 或反向缓存）。
    pub domains: Vec<String>,
    pub app: Option<AppProtocol>,
}

#[derive(Debug, Clone)]
struct FlowInfo {
    process: Option<ProcessInfo>,
    domains: Vec<String>,
    app: Option<AppProtocol>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
            Protocol::Icmp => "ICMP",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppProtocol {
    Dns,
    Tls,
    Http,
    Quic,
    Ssh,
}

impl AppProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            AppProtocol::Dns => "dns",
            AppProtocol::Tls => "tls",
            AppProtocol::Http => "http",
            AppProtocol::Quic => "quic",
            AppProtocol::Ssh => "ssh",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "dns" => Some(AppProtocol::Dns),
            "tls" | "https" => Some(AppProtocol::Tls),
            "http" => Some(AppProtocol::Http),
            "quic" => Some(AppProtocol::Quic),
            "ssh" => Some(AppProtocol::Ssh),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Any,
    Source,
    Destination,
}

/// `host` 的匹配目标：IP 直接使用，主机名在启动时解析成地址列表。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostTarget {
    Addresses(Vec<IpAddr>),
    Name(String),
}

/// 解析后的过滤表达式。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Filter {
    Protocol(Protocol),
    IpVersion(bool),
    Host {
        direction: Direction,
        target: HostTarget,
    },
    Net {
        direction: Direction,
        network: IpAddr,
        prefix: u8,
    },
    Port {
        direction: Direction,
        port: u16,
    },
    PortRange {
        direction: Direction,
        start: u16,
        end: u16,
    },
    Domain(String),
    Process(String),
    App(AppProtocol),
    And(Box<Filter>, Box<Filter>),
    Or(Box<Filter>, Box<Filter>),
    Not(Box<Filter>),
}

impl Filter {
    /// 解析 tcpdump 风格表达式；语法错误时返回带位置的错误。
    pub fn parse(expression: &str) -> Result<Self> {
        let tokens: Vec<String> = expression
            .replace('(', " ( ")
            .replace(')', " ) ")
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        if tokens.is_empty() {
            bail!("capture filter 不能为空");
        }
        let mut parser = Parser { tokens, index: 0 };
        let filter = parser.parse_or()?;
        if let Some(token) = parser.peek() {
            bail!("capture filter 存在多余内容 `{token}`");
        }
        Ok(filter)
    }

    /// 把表达式中的 `host <hostname>` 解析成地址列表。
    ///
    /// 必须在安装 TUN 路由之前调用，否则本地 DNS 查询可能被送进 TUN。
    /// 与 tcpdump 一样，只在启动时解析一次。
    pub async fn resolve_hostnames(self) -> Result<Self> {
        match self {
            Filter::Host { direction, target } => {
                let target = match target {
                    HostTarget::Addresses(addresses) => HostTarget::Addresses(addresses),
                    HostTarget::Name(name) => {
                        let resolved = timeout(
                            HOST_RESOLVE_TIMEOUT,
                            tokio::net::lookup_host((name.as_str(), 0)),
                        )
                        .await
                        .with_context(|| format!("解析 capture host `{name}` 超时"))?
                        .with_context(|| format!("无法解析 capture host `{name}`"))?;
                        let mut addresses: Vec<IpAddr> = Vec::new();
                        for address in resolved {
                            if !addresses.contains(&address.ip()) {
                                addresses.push(address.ip());
                            }
                        }
                        if addresses.is_empty() {
                            bail!("capture host `{name}` 没有解析出任何地址");
                        }
                        HostTarget::Addresses(addresses)
                    }
                };
                Ok(Filter::Host { direction, target })
            }
            Filter::And(left, right) => {
                let left = Box::pin(left.resolve_hostnames()).await?;
                let right = Box::pin(right.resolve_hostnames()).await?;
                Ok(Filter::And(Box::new(left), Box::new(right)))
            }
            Filter::Or(left, right) => {
                let left = Box::pin(left.resolve_hostnames()).await?;
                let right = Box::pin(right.resolve_hostnames()).await?;
                Ok(Filter::Or(Box::new(left), Box::new(right)))
            }
            Filter::Not(inner) => {
                let inner = Box::pin(inner.resolve_hostnames()).await?;
                Ok(Filter::Not(Box::new(inner)))
            }
            other => Ok(other),
        }
    }

    fn matches(&self, packet: &PacketContext<'_>) -> bool {
        match self {
            Filter::Protocol(protocol) => packet.protocol == *protocol,
            Filter::IpVersion(ipv6) => packet.ipv6 == *ipv6,
            Filter::Host { direction, target } => match target {
                HostTarget::Addresses(addresses) => addresses
                    .iter()
                    .any(|address| direction.matches_ip(packet, *address)),
                // 未经 resolve_hostnames 的表达式不应参与匹配。
                HostTarget::Name(_) => false,
            },
            Filter::Net {
                direction,
                network,
                prefix,
            } => direction.matches_net(packet, *network, *prefix),
            Filter::Port { direction, port } => direction.matches_port(packet, *port),
            Filter::PortRange {
                direction,
                start,
                end,
            } => direction.matches_port_range(packet, *start, *end),
            Filter::Domain(domain) => packet
                .domains
                .iter()
                .any(|candidate| domain_matches(candidate, domain)),
            Filter::Process(name) => packet.process.is_some_and(|process| process.matches(name)),
            Filter::App(app) => packet.app == Some(*app),
            Filter::And(left, right) => left.matches(packet) && right.matches(packet),
            Filter::Or(left, right) => left.matches(packet) || right.matches(packet),
            Filter::Not(inner) => !inner.matches(packet),
        }
    }

    fn needs_process(&self) -> bool {
        match self {
            Filter::Process(_) => true,
            Filter::And(left, right) | Filter::Or(left, right) => {
                left.needs_process() || right.needs_process()
            }
            Filter::Not(inner) => inner.needs_process(),
            _ => false,
        }
    }
}

impl Direction {
    fn matches_ip(self, packet: &PacketContext<'_>, address: IpAddr) -> bool {
        match self {
            Direction::Any => packet.source == address || packet.destination == address,
            Direction::Source => packet.source == address,
            Direction::Destination => packet.destination == address,
        }
    }

    fn matches_net(self, packet: &PacketContext<'_>, network: IpAddr, prefix: u8) -> bool {
        match self {
            Direction::Any => {
                ip_in_network(packet.source, network, prefix)
                    || ip_in_network(packet.destination, network, prefix)
            }
            Direction::Source => ip_in_network(packet.source, network, prefix),
            Direction::Destination => ip_in_network(packet.destination, network, prefix),
        }
    }

    fn matches_port(self, packet: &PacketContext<'_>, port: u16) -> bool {
        match self {
            Direction::Any => {
                packet.source_port == Some(port) || packet.destination_port == Some(port)
            }
            Direction::Source => packet.source_port == Some(port),
            Direction::Destination => packet.destination_port == Some(port),
        }
    }

    fn matches_port_range(self, packet: &PacketContext<'_>, start: u16, end: u16) -> bool {
        let contains = |port: Option<u16>| port.is_some_and(|port| (start..=end).contains(&port));
        match self {
            Direction::Any => contains(packet.source_port) || contains(packet.destination_port),
            Direction::Source => contains(packet.source_port),
            Direction::Destination => contains(packet.destination_port),
        }
    }
}

struct Parser {
    tokens: Vec<String>,
    index: usize,
}

impl Parser {
    fn peek(&self) -> Option<&str> {
        self.tokens.get(self.index).map(String::as_str)
    }

    fn next(&mut self) -> Option<String> {
        let token = self.tokens.get(self.index)?.clone();
        self.index += 1;
        Some(token)
    }

    fn peek_is(&self, keyword: &str) -> bool {
        self.peek()
            .is_some_and(|token| token.eq_ignore_ascii_case(keyword))
    }

    fn parse_or(&mut self) -> Result<Filter> {
        let mut filter = self.parse_and()?;
        while self.peek_is("or") {
            self.index += 1;
            let right = self.parse_and()?;
            filter = Filter::Or(Box::new(filter), Box::new(right));
        }
        Ok(filter)
    }

    fn parse_and(&mut self) -> Result<Filter> {
        let mut filter = self.parse_not()?;
        while self.peek_is("and") {
            self.index += 1;
            let right = self.parse_not()?;
            filter = Filter::And(Box::new(filter), Box::new(right));
        }
        Ok(filter)
    }

    fn parse_not(&mut self) -> Result<Filter> {
        if self.peek_is("not") {
            self.index += 1;
            Ok(Filter::Not(Box::new(self.parse_not()?)))
        } else {
            self.parse_primary()
        }
    }

    fn parse_primary(&mut self) -> Result<Filter> {
        if self.peek_is("(") {
            self.index += 1;
            let filter = self.parse_or()?;
            if !self.peek_is(")") {
                bail!("capture filter 缺少右括号");
            }
            self.index += 1;
            Ok(filter)
        } else {
            self.parse_primitive()
        }
    }

    fn parse_primitive(&mut self) -> Result<Filter> {
        let token = self
            .next()
            .ok_or_else(|| anyhow::anyhow!("capture filter 表达式意外结束"))?;
        match token.to_ascii_lowercase().as_str() {
            "tcp" => Ok(Filter::Protocol(Protocol::Tcp)),
            "udp" => Ok(Filter::Protocol(Protocol::Udp)),
            "icmp" => Ok(Filter::Protocol(Protocol::Icmp)),
            "ip" => Ok(Filter::IpVersion(false)),
            "ip6" => Ok(Filter::IpVersion(true)),
            "src" => self.parse_direction(Direction::Source),
            "dst" => self.parse_direction(Direction::Destination),
            "host" => self.parse_host(Direction::Any),
            "net" => self.parse_net(Direction::Any),
            "port" => self.parse_port(Direction::Any),
            "portrange" => self.parse_port_range(Direction::Any),
            "domain" => {
                let value = self
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("domain 后缺少域名"))?;
                Ok(Filter::Domain(normalize_domain(&value)?))
            }
            "process" => {
                let value = self
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("process 后缺少进程名"))?;
                let value = value.trim();
                if value.is_empty() {
                    bail!("process 后的进程名不能为空");
                }
                Ok(Filter::Process(value.to_owned()))
            }
            "app" => {
                let value = self
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("app 后缺少协议名"))?;
                let app = AppProtocol::parse(&value).ok_or_else(|| {
                    anyhow::anyhow!("不支持的应用层协议 `{value}`（可选 dns/tls/http/quic/ssh）")
                })?;
                Ok(Filter::App(app))
            }
            other => bail!("不支持的过滤关键字 `{other}`"),
        }
    }

    fn parse_direction(&mut self, direction: Direction) -> Result<Filter> {
        let token = self
            .next()
            .ok_or_else(|| anyhow::anyhow!("src/dst 后缺少 host/net/port/portrange"))?;
        match token.to_ascii_lowercase().as_str() {
            "host" => self.parse_host(direction),
            "net" => self.parse_net(direction),
            "port" => self.parse_port(direction),
            "portrange" => self.parse_port_range(direction),
            other => bail!("src/dst 后需要 host/net/port/portrange，实际是 `{other}`"),
        }
    }

    fn parse_host(&mut self, direction: Direction) -> Result<Filter> {
        let value = self
            .next()
            .ok_or_else(|| anyhow::anyhow!("host 后缺少 IP 地址或主机名"))?;
        if value.contains('/') {
            bail!("host `{value}` 不接受 CIDR，请使用 net");
        }
        let target = match value.parse() {
            Ok(address) => HostTarget::Addresses(vec![address]),
            Err(_) => {
                let name = value.trim_end_matches('.').to_ascii_lowercase();
                if name.is_empty() {
                    bail!("host 后的主机名不能为空");
                }
                HostTarget::Name(name)
            }
        };
        Ok(Filter::Host { direction, target })
    }

    fn parse_net(&mut self, direction: Direction) -> Result<Filter> {
        let value = self
            .next()
            .ok_or_else(|| anyhow::anyhow!("net 后缺少 CIDR"))?;
        let (network, prefix) = parse_cidr(&value)?;
        Ok(Filter::Net {
            direction,
            network,
            prefix,
        })
    }

    fn parse_port(&mut self, direction: Direction) -> Result<Filter> {
        let value = self
            .next()
            .ok_or_else(|| anyhow::anyhow!("port 后缺少端口号"))?;
        let port = value
            .parse()
            .map_err(|_| anyhow::anyhow!("无效的端口号 `{value}`"))?;
        Ok(Filter::Port { direction, port })
    }

    fn parse_port_range(&mut self, direction: Direction) -> Result<Filter> {
        let value = self
            .next()
            .ok_or_else(|| anyhow::anyhow!("portrange 后缺少范围"))?;
        let (start, end) = value
            .split_once('-')
            .ok_or_else(|| anyhow::anyhow!("端口范围必须形如 `1000-2000`"))?;
        let start: u16 = start
            .parse()
            .map_err(|_| anyhow::anyhow!("无效的端口范围 `{value}`"))?;
        let end: u16 = end
            .parse()
            .map_err(|_| anyhow::anyhow!("无效的端口范围 `{value}`"))?;
        if start > end {
            bail!("端口范围起点不能大于终点：`{value}`");
        }
        Ok(Filter::PortRange {
            direction,
            start,
            end,
        })
    }
}

struct PacketContext<'a> {
    protocol: Protocol,
    ipv6: bool,
    source: IpAddr,
    source_port: Option<u16>,
    destination: IpAddr,
    destination_port: Option<u16>,
    process: Option<&'a ProcessInfo>,
    domains: &'a [String],
    app: Option<AppProtocol>,
}

struct ParsedPacket<'a> {
    protocol: Protocol,
    ipv6: bool,
    source: IpAddr,
    source_port: Option<u16>,
    destination: IpAddr,
    destination_port: Option<u16>,
    payload: &'a [u8],
}

fn parse_packet(packet: &[u8]) -> Option<ParsedPacket<'_>> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => parse_ipv4(packet),
        Some(6) => parse_ipv6(packet),
        _ => None,
    }
}

fn parse_ipv4(packet: &[u8]) -> Option<ParsedPacket<'_>> {
    if packet.len() < 20 {
        return None;
    }
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    if header_len < 20 || packet.len() < header_len {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len < header_len || total_len > packet.len() {
        return None;
    }
    let packet = &packet[..total_len];
    let protocol = match packet[9] {
        6 => Protocol::Tcp,
        17 => Protocol::Udp,
        1 => Protocol::Icmp,
        _ => return None,
    };
    let source = IpAddr::V4(std::net::Ipv4Addr::new(
        packet[12], packet[13], packet[14], packet[15],
    ));
    let destination = IpAddr::V4(std::net::Ipv4Addr::new(
        packet[16], packet[17], packet[18], packet[19],
    ));
    // 非首片分片没有完整的上层头部，端口不可信。
    let (source_port, destination_port, payload_offset) =
        if u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff != 0 {
            (None, None, packet.len())
        } else {
            transport(packet, header_len, protocol)
        };
    Some(ParsedPacket {
        protocol,
        ipv6: false,
        source,
        source_port,
        destination,
        destination_port,
        payload: &packet[payload_offset..],
    })
}

fn parse_ipv6(packet: &[u8]) -> Option<ParsedPacket<'_>> {
    if packet.len() < 40 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let total_len = 40 + payload_len;
    if total_len > packet.len() {
        return None;
    }
    let packet = &packet[..total_len];
    // 暂时不处理带扩展头的 IPv6 报文。
    let protocol = match packet[6] {
        6 => Protocol::Tcp,
        17 => Protocol::Udp,
        58 => Protocol::Icmp,
        _ => return None,
    };
    let source = IpAddr::V6(std::net::Ipv6Addr::from(
        <[u8; 16]>::try_from(&packet[8..24]).ok()?,
    ));
    let destination = IpAddr::V6(std::net::Ipv6Addr::from(
        <[u8; 16]>::try_from(&packet[24..40]).ok()?,
    ));
    let (source_port, destination_port, payload_offset) = transport(packet, 40, protocol);
    Some(ParsedPacket {
        protocol,
        ipv6: true,
        source,
        source_port,
        destination,
        destination_port,
        payload: &packet[payload_offset..],
    })
}

/// 读取传输层端口，并返回应用层载荷的起始位置。
fn transport(
    packet: &[u8],
    header_len: usize,
    protocol: Protocol,
) -> (Option<u16>, Option<u16>, usize) {
    if protocol == Protocol::Icmp || packet.len() < header_len + 4 {
        return (None, None, packet.len());
    }
    let source_port = u16::from_be_bytes([packet[header_len], packet[header_len + 1]]);
    let destination_port = u16::from_be_bytes([packet[header_len + 2], packet[header_len + 3]]);
    let payload_offset = match protocol {
        Protocol::Tcp if packet.len() >= header_len + 20 => {
            let data_offset = usize::from(packet[header_len + 12] >> 4) * 4;
            (header_len + data_offset.max(20)).min(packet.len())
        }
        Protocol::Udp => (header_len + 8).min(packet.len()),
        _ => packet.len(),
    };
    (Some(source_port), Some(destination_port), payload_offset)
}

fn detect_app(packet: &ParsedPacket<'_>) -> Option<AppProtocol> {
    let dns_port = [packet.source_port, packet.destination_port]
        .into_iter()
        .flatten()
        .any(|port| DNS_PORTS.contains(&port));
    match packet.protocol {
        Protocol::Tcp => {
            if dns_port {
                return Some(AppProtocol::Dns);
            }
            if packet.payload.starts_with(&[0x16, 0x03]) {
                return Some(AppProtocol::Tls);
            }
            if is_http_payload(packet.payload) {
                return Some(AppProtocol::Http);
            }
            if packet.source_port == Some(22)
                || packet.destination_port == Some(22)
                || packet.payload.starts_with(b"SSH-")
            {
                return Some(AppProtocol::Ssh);
            }
            None
        }
        Protocol::Udp => {
            if dns_port {
                Some(AppProtocol::Dns)
            } else if packet.destination_port == Some(443)
                && packet.payload.first().is_some_and(|byte| byte & 0x80 != 0)
            {
                Some(AppProtocol::Quic)
            } else {
                None
            }
        }
        Protocol::Icmp => None,
    }
}

fn domain_from_payload(packet: &ParsedPacket<'_>, app: Option<AppProtocol>) -> Option<String> {
    match app? {
        AppProtocol::Dns => {
            let payload = if packet.protocol == Protocol::Tcp {
                packet.payload.get(2..)?
            } else {
                packet.payload
            };
            question_name(payload).map(|name| normalize_domain_name(&name))
        }
        AppProtocol::Tls => tls_server_name(packet.payload),
        AppProtocol::Http => http_host(packet.payload),
        _ => None,
    }
}

fn is_http_payload(payload: &[u8]) -> bool {
    const METHODS: [&[u8]; 9] = [
        b"GET ",
        b"POST ",
        b"PUT ",
        b"HEAD ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
        b"TRACE ",
    ];
    payload.starts_with(b"HTTP/") || METHODS.iter().any(|method| payload.starts_with(method))
}

fn http_host(payload: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(payload).ok()?;
    if !is_http_request_text(text) {
        return None;
    }
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("host") {
            return Some(normalize_host(value.trim()));
        }
    }
    None
}

fn is_http_request_text(text: &str) -> bool {
    const METHODS: [&str; 9] = [
        "GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE ",
    ];
    text.starts_with("HTTP/") || METHODS.iter().any(|method| text.starts_with(method))
}

/// 去掉 Host 中的端口与 IPv6 方括号。
fn normalize_host(value: &str) -> String {
    let value = if let Some(stripped) = value.strip_prefix('[') {
        stripped.split(']').next().unwrap_or(stripped)
    } else if let Some((host, port)) = value.rsplit_once(':') {
        if port.chars().all(|character| character.is_ascii_digit()) {
            host
        } else {
            value
        }
    } else {
        value
    };
    normalize_domain_name(value)
}

fn normalize_domain_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// 从 TLS ClientHello 中提取 SNI。
fn tls_server_name(payload: &[u8]) -> Option<String> {
    if payload.len() < 5 || payload[0] != 0x16 || payload[1] != 0x03 {
        return None;
    }
    let record_len = usize::from(u16::from_be_bytes([payload[3], payload[4]]));
    let record = payload.get(5..5 + record_len)?;
    if record.first().copied()? != 0x01 {
        return None;
    }
    let hello_len = read_u24(record.get(1..4)?)?;
    let hello = record.get(4..4 + hello_len)?;

    let mut offset = 34; // version(2) + random(32)
    let session_len = usize::from(*hello.get(offset)?);
    offset += 1 + session_len;
    let cipher_len = usize::from(read_u16(hello.get(offset..offset + 2)?)?);
    offset += 2 + cipher_len;
    let compression_len = usize::from(*hello.get(offset)?);
    offset += 1 + compression_len;
    let extensions_len = usize::from(read_u16(hello.get(offset..offset + 2)?)?);
    offset += 2;
    let extensions = hello.get(offset..offset + extensions_len)?;

    let mut index = 0;
    while index + 4 <= extensions.len() {
        let extension_type = u16::from_be_bytes([extensions[index], extensions[index + 1]]);
        let extension_len = usize::from(u16::from_be_bytes([
            extensions[index + 2],
            extensions[index + 3],
        ]));
        let data = extensions.get(index + 4..index + 4 + extension_len)?;
        if extension_type == 0 {
            let list_len = usize::from(read_u16(data.get(0..2)?)?);
            let list = data.get(2..2 + list_len)?;
            let mut entry = 0;
            while entry + 3 <= list.len() {
                let name_type = list[entry];
                let name_len = usize::from(u16::from_be_bytes([list[entry + 1], list[entry + 2]]));
                let name = list.get(entry + 3..entry + 3 + name_len)?;
                if name_type == 0 {
                    let name = std::str::from_utf8(name).ok()?;
                    return Some(normalize_domain_name(name));
                }
                entry += 3 + name_len;
            }
        }
        index += 4 + extension_len;
    }
    None
}

fn read_u16(bytes: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(<[u8; 2]>::try_from(bytes).ok()?))
}

fn read_u24(bytes: &[u8]) -> Option<usize> {
    let bytes: [u8; 3] = bytes.try_into().ok()?;
    Some((usize::from(bytes[0]) << 16) | (usize::from(bytes[1]) << 8) | usize::from(bytes[2]))
}

fn domain_matches(name: &str, domain: &str) -> bool {
    name == domain
        || name
            .strip_suffix(domain)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn ip_in_network(ip: IpAddr, network: IpAddr, prefix: u8) -> bool {
    match (ip, network) {
        (IpAddr::V4(ip), IpAddr::V4(network)) => {
            if prefix > 32 {
                return false;
            }
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(prefix))
            };
            (u32::from(ip) & mask) == (u32::from(network) & mask)
        }
        (IpAddr::V6(ip), IpAddr::V6(network)) => {
            if prefix > 128 {
                return false;
            }
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(prefix))
            };
            (u128::from(ip) & mask) == (u128::from(network) & mask)
        }
        _ => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    protocol: Protocol,
    source: IpAddr,
    source_port: u16,
    destination: IpAddr,
    destination_port: u16,
}

impl FlowKey {
    fn new(packet: &ParsedPacket<'_>) -> Self {
        Self {
            protocol: packet.protocol,
            source: packet.source,
            source_port: packet.source_port.unwrap_or(0),
            destination: packet.destination,
            destination_port: packet.destination_port.unwrap_or(0),
        }
    }
}

struct FlowState {
    app: Option<AppProtocol>,
    domains: Vec<String>,
    process: Option<ProcessInfo>,
    process_checked: bool,
    /// 上一次输出 debug 日志时的流元数据，用于抑制重复的逐包日志。
    log_signature: Option<(Option<AppProtocol>, Vec<String>)>,
    expires_at: Instant,
}

impl FlowState {
    fn new(now: Instant) -> Self {
        Self {
            app: None,
            domains: Vec::new(),
            process: None,
            process_checked: false,
            log_signature: None,
            expires_at: now + FLOW_TTL,
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::{
        collections::HashMap,
        fs,
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        time::{Duration, Instant},
    };

    use super::{ParsedPacket, Protocol};

    const SNAPSHOT_TTL: Duration = Duration::from_secs(2);

    #[derive(Debug, Clone)]
    pub struct ProcessInfo {
        pub pid: u32,
        pub name: String,
        pub exe: Option<String>,
    }

    impl ProcessInfo {
        pub fn matches(&self, name: &str) -> bool {
            self.name.eq_ignore_ascii_case(name)
                || self
                    .exe
                    .as_deref()
                    .is_some_and(|exe| exe.eq_ignore_ascii_case(name))
        }
    }

    struct SocketEntry {
        protocol: Protocol,
        local: (IpAddr, u16),
        remote: Option<(IpAddr, u16)>,
        inode: u64,
    }

    struct Snapshot {
        built: Instant,
        sockets: Vec<SocketEntry>,
        processes: HashMap<u64, ProcessInfo>,
    }

    #[derive(Default)]
    pub struct Resolver {
        snapshot: Option<Snapshot>,
    }

    impl Resolver {
        pub fn lookup(&mut self, packet: &ParsedPacket<'_>) -> Option<ProcessInfo> {
            let (Some(source_port), Some(destination_port)) =
                (packet.source_port, packet.destination_port)
            else {
                return None;
            };
            if !matches!(packet.protocol, Protocol::Tcp | Protocol::Udp) {
                return None;
            }

            let now = Instant::now();
            if self
                .snapshot
                .as_ref()
                .is_none_or(|snapshot| now.duration_since(snapshot.built) >= SNAPSHOT_TTL)
            {
                self.snapshot = Some(Snapshot::build());
            }
            let snapshot = self.snapshot.as_ref()?;
            let entry = snapshot.sockets.iter().find(|entry| {
                entry.protocol == packet.protocol
                    && entry.local.1 == source_port
                    // 未绑定源地址的 socket 在 /proc 中显示为 0.0.0.0 / ::。
                    && (entry.local.0 == packet.source || entry.local.0.is_unspecified())
                    && match entry.remote {
                        Some(remote) => remote == (packet.destination, destination_port),
                        // UDP 的未连接 socket 没有远端地址；TCP 必须有。
                        None => packet.protocol == Protocol::Udp,
                    }
            })?;
            snapshot.processes.get(&entry.inode).cloned()
        }
    }

    impl Snapshot {
        fn build() -> Self {
            let mut sockets = Vec::new();
            for (path, protocol) in [
                ("/proc/net/tcp", Protocol::Tcp),
                ("/proc/net/tcp6", Protocol::Tcp),
                ("/proc/net/udp", Protocol::Udp),
                ("/proc/net/udp6", Protocol::Udp),
            ] {
                sockets.extend(read_sockets(path, protocol));
            }
            Self {
                built: Instant::now(),
                sockets,
                processes: read_processes(),
            }
        }
    }

    fn read_sockets(path: &str, protocol: Protocol) -> Vec<SocketEntry> {
        let Ok(text) = fs::read_to_string(path) else {
            return Vec::new();
        };
        text.lines()
            .skip(1)
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                let local = parse_endpoint(fields.get(1)?)?;
                let remote = parse_endpoint(fields.get(2)?)?;
                let inode = fields.get(9)?.parse().ok()?;
                let remote = if remote.0.is_unspecified() && remote.1 == 0 {
                    None
                } else {
                    Some(remote)
                };
                Some(SocketEntry {
                    protocol,
                    local,
                    remote,
                    inode,
                })
            })
            .collect()
    }

    fn parse_endpoint(value: &str) -> Option<(IpAddr, u16)> {
        let (address, port) = value.split_once(':')?;
        let port = u16::from_str_radix(port, 16).ok()?;
        Some((parse_proc_address(address)?, port))
    }

    /// `/proc/net/*` 中的地址按主机字节序的 32 位字输出。
    fn parse_proc_address(value: &str) -> Option<IpAddr> {
        match value.len() {
            8 => {
                let raw = u32::from_str_radix(value, 16).ok()?;
                Some(IpAddr::V4(Ipv4Addr::from(raw.to_le_bytes())))
            }
            32 => {
                let mut bytes = [0u8; 16];
                for (index, chunk) in value.as_bytes().chunks(8).enumerate() {
                    let chunk = std::str::from_utf8(chunk).ok()?;
                    let word = u32::from_str_radix(chunk, 16).ok()?;
                    bytes[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
                }
                Some(IpAddr::V6(Ipv6Addr::from(bytes)))
            }
            _ => None,
        }
    }

    /// 扫描 `/proc/*/fd`，建立 socket inode → 进程的映射。
    fn read_processes() -> HashMap<u64, ProcessInfo> {
        let mut processes = HashMap::new();
        let Ok(entries) = fs::read_dir("/proc") else {
            return processes;
        };
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            else {
                continue;
            };
            let path = entry.path();
            let Ok(fds) = fs::read_dir(path.join("fd")) else {
                continue;
            };
            let mut info: Option<(String, Option<String>)> = None;
            for fd in fds.flatten() {
                let Ok(target) = fs::read_link(fd.path()) else {
                    continue;
                };
                let Some(target) = target.to_str() else {
                    continue;
                };
                let Some(inode) = target
                    .strip_prefix("socket:[")
                    .and_then(|value| value.strip_suffix(']'))
                    .and_then(|value| value.parse::<u64>().ok())
                else {
                    continue;
                };
                let (name, exe) = info
                    .get_or_insert_with(|| {
                        let name = fs::read_to_string(path.join("comm"))
                            .unwrap_or_default()
                            .trim()
                            .to_owned();
                        let exe = fs::read_link(path.join("exe")).ok().and_then(|path| {
                            path.file_name()
                                .map(|name| name.to_string_lossy().into_owned())
                        });
                        (name, exe)
                    })
                    .clone();
                if !name.is_empty() {
                    processes
                        .entry(inode)
                        .or_insert(ProcessInfo { pid, name, exe });
                }
            }
        }
        processes
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parses_proc_addresses() {
            assert_eq!(
                parse_proc_address("0100007F").unwrap(),
                "127.0.0.1".parse::<IpAddr>().unwrap()
            );
            assert_eq!(
                parse_proc_address("00000000000000000000000001000000").unwrap(),
                "::1".parse::<IpAddr>().unwrap()
            );
            assert_eq!(
                parse_endpoint("0100007F:1F90").unwrap(),
                ("127.0.0.1".parse::<IpAddr>().unwrap(), 8080)
            );
            assert!(parse_proc_address("xyz").is_none());
        }

        #[test]
        fn resolves_process_for_local_tcp_connection() {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let client = std::net::TcpStream::connect(address).unwrap();
            let (server, _) = listener.accept().unwrap();

            let local = client.local_addr().unwrap();
            let remote = client.peer_addr().unwrap();
            let packet = ParsedPacket {
                protocol: Protocol::Tcp,
                ipv6: false,
                source: local.ip(),
                source_port: Some(local.port()),
                destination: remote.ip(),
                destination_port: Some(remote.port()),
                payload: &[],
            };

            let mut resolver = Resolver::default();
            let process = resolver.lookup(&packet).expect("process should be found");
            assert_eq!(process.pid, std::process::id());
            drop(server);
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use super::ParsedPacket;

    #[derive(Debug, Clone)]
    #[allow(dead_code)]
    pub struct ProcessInfo {
        pub pid: u32,
        pub name: String,
        pub exe: Option<String>,
    }

    impl ProcessInfo {
        pub fn matches(&self, _name: &str) -> bool {
            false
        }
    }

    #[derive(Default)]
    pub struct Resolver;

    impl Resolver {
        pub fn lookup(&mut self, _packet: &ParsedPacket<'_>) -> Option<ProcessInfo> {
            None
        }
    }
}

use platform::{ProcessInfo, Resolver as ProcessResolver};

#[cfg(test)]
mod tests {
    use super::*;
    use loach_common::dns::AnswerRecord;

    fn packet_context<'a>(
        protocol: Protocol,
        source: &str,
        source_port: u16,
        destination: &str,
        destination_port: u16,
    ) -> PacketContext<'a> {
        PacketContext {
            protocol,
            ipv6: source.contains(':') || destination.contains(':'),
            source: source.parse().unwrap(),
            source_port: Some(source_port),
            destination: destination.parse().unwrap(),
            destination_port: Some(destination_port),
            process: None,
            domains: &[],
            app: None,
        }
    }

    fn ipv4_tcp(payload: &[u8], source_port: u16, destination_port: u16) -> Vec<u8> {
        let mut packet = vec![0u8; 40 + payload.len()];
        let total_len = packet.len() as u16;
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&total_len.to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[93, 184, 216, 34]);
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());
        packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
        packet[32] = 0x50; // TCP data offset = 5
        packet[40..].copy_from_slice(payload);
        packet
    }

    fn ipv4_udp(payload: &[u8], source_port: u16, destination_port: u16) -> Vec<u8> {
        let mut packet = vec![0u8; 28 + payload.len()];
        let total_len = packet.len() as u16;
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&total_len.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[93, 184, 216, 34]);
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());
        packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
        packet[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        packet[28..].copy_from_slice(payload);
        packet
    }

    fn ipv4_icmp() -> Vec<u8> {
        let mut packet = vec![0u8; 24];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&24u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 1;
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[93, 184, 216, 34]);
        packet[20] = 8;
        packet
    }

    fn ipv6_udp(payload: &[u8], source_port: u16, destination_port: u16) -> Vec<u8> {
        let mut packet = vec![0u8; 48 + payload.len()];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        packet[6] = 17;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&"fd00::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
        packet[24..40].copy_from_slice(
            &"2001:db8::53"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        packet[40..42].copy_from_slice(&source_port.to_be_bytes());
        packet[42..44].copy_from_slice(&destination_port.to_be_bytes());
        packet[44..46].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        packet[48..].copy_from_slice(payload);
        packet
    }

    fn dns_query(name: &str) -> Vec<u8> {
        let mut payload = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            payload.push(label.len() as u8);
            payload.extend_from_slice(label.as_bytes());
        }
        payload.push(0);
        payload.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        payload
    }

    fn tls_client_hello(server_name: &str) -> Vec<u8> {
        let name = server_name.as_bytes();
        let mut entry = vec![0u8];
        entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
        entry.extend_from_slice(name);

        let mut extension_data = Vec::new();
        extension_data.extend_from_slice(&(entry.len() as u16).to_be_bytes());
        extension_data.extend_from_slice(&entry);

        let mut extension = vec![0x00, 0x00]; // server_name
        extension.extend_from_slice(&(extension_data.len() as u16).to_be_bytes());
        extension.extend_from_slice(&extension_data);

        let mut hello = Vec::new();
        hello.extend_from_slice(&[0x03, 0x03]);
        hello.extend_from_slice(&[0u8; 32]);
        hello.push(0); // session id
        hello.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        hello.extend_from_slice(&[0x01, 0x00]); // compression
        hello.extend_from_slice(&(extension.len() as u16).to_be_bytes());
        hello.extend_from_slice(&extension);

        let mut handshake = vec![0x01];
        let len = hello.len();
        handshake.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        handshake.extend_from_slice(&hello);

        let mut record = vec![0x16, 0x03, 0x01];
        let len = handshake.len();
        record.extend_from_slice(&(len as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn parses_filter_expressions() {
        for expression in [
            "tcp and port 443",
            "(tcp or udp) and not port 53",
            "src host 10.0.0.1 and dst net 10.0.0.0/8",
            "portrange 1000-2000",
            "app tls and domain example.com",
            "process curl",
            "ip6 and udp",
        ] {
            assert!(
                Filter::parse(expression).is_ok(),
                "`{expression}` should parse"
            );
        }

        for expression in [
            "",
            "tcp and",
            "port 70000",
            "net 1.2.3.4",
            "unknown",
            "(tcp",
            "portrange 2000-1000",
            "app foo",
            "src foo",
        ] {
            assert!(
                Filter::parse(expression).is_err(),
                "`{expression}` should fail"
            );
        }
    }

    #[test]
    fn matches_core_expressions() {
        let tcp = packet_context(Protocol::Tcp, "10.0.0.1", 12345, "93.184.216.34", 443);
        assert!(Filter::parse("tcp and dst port 443").unwrap().matches(&tcp));
        assert!(!Filter::parse("udp or port 80").unwrap().matches(&tcp));
        assert!(Filter::parse("not port 80").unwrap().matches(&tcp));
        assert!(
            Filter::parse("src host 10.0.0.1 and dst net 93.184.216.0/24")
                .unwrap()
                .matches(&tcp)
        );
        assert!(
            Filter::parse("portrange 12000-13000")
                .unwrap()
                .matches(&tcp)
        );
        assert!(Filter::parse("ip").unwrap().matches(&tcp));
        assert!(!Filter::parse("ip6").unwrap().matches(&tcp));

        let udp6 = packet_context(Protocol::Udp, "fd00::1", 5353, "2001:db8::53", 53);
        assert!(
            Filter::parse("ip6 and udp and dst port 53")
                .unwrap()
                .matches(&udp6)
        );
        assert!(Filter::parse("net 2001:db8::/32").unwrap().matches(&udp6));
    }

    #[test]
    fn matches_domain_and_app() {
        let domains = vec!["www.example.com".to_owned()];
        let mut context = packet_context(Protocol::Tcp, "10.0.0.1", 12345, "93.184.216.34", 443);
        context.domains = &domains;
        context.app = Some(AppProtocol::Tls);

        assert!(
            Filter::parse("domain example.com")
                .unwrap()
                .matches(&context)
        );
        assert!(!Filter::parse("domain other.com").unwrap().matches(&context));
        assert!(Filter::parse("app tls").unwrap().matches(&context));
        assert!(!Filter::parse("app http").unwrap().matches(&context));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn matches_process_name() {
        let process = ProcessInfo {
            pid: 42,
            name: "curl".to_owned(),
            exe: Some("curl".to_owned()),
        };
        let mut context = packet_context(Protocol::Tcp, "10.0.0.1", 12345, "93.184.216.34", 443);
        context.process = Some(&process);

        assert!(Filter::parse("process curl").unwrap().matches(&context));
        assert!(Filter::parse("process CURL").unwrap().matches(&context));
        assert!(!Filter::parse("process wget").unwrap().matches(&context));
    }

    #[test]
    fn parses_ipv4_and_ipv6_packets() {
        let packet = ipv4_tcp(b"hello", 12345, 443);
        let parsed = parse_packet(&packet).unwrap();
        assert_eq!(parsed.protocol, Protocol::Tcp);
        assert_eq!(parsed.source, "10.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(parsed.source_port, Some(12345));
        assert_eq!(
            parsed.destination,
            "93.184.216.34".parse::<IpAddr>().unwrap()
        );
        assert_eq!(parsed.destination_port, Some(443));
        assert_eq!(parsed.payload, b"hello");
        assert!(!parsed.ipv6);

        let packet = ipv6_udp(b"query", 5353, 53);
        let parsed = parse_packet(&packet).unwrap();
        assert!(parsed.ipv6);
        assert_eq!(parsed.protocol, Protocol::Udp);
        assert_eq!(parsed.destination_port, Some(53));
        assert_eq!(parsed.payload, b"query");
    }

    #[test]
    fn handles_icmp_and_fragments() {
        let icmp = ipv4_icmp();
        let parsed = parse_packet(&icmp).unwrap();
        assert_eq!(parsed.protocol, Protocol::Icmp);
        assert_eq!(parsed.source_port, None);

        let mut fragment = ipv4_tcp(b"", 1234, 443);
        fragment[7] = 1;
        let parsed = parse_packet(&fragment).unwrap();
        assert_eq!(parsed.protocol, Protocol::Tcp);
        assert_eq!(parsed.source_port, None);
        assert!(parsed.payload.is_empty());
    }

    #[test]
    fn detects_application_protocols() {
        let dns = dns_query("www.example.com");
        let packet = ipv4_udp(&dns, 40000, 53);
        let parsed = parse_packet(&packet).unwrap();
        assert_eq!(detect_app(&parsed), Some(AppProtocol::Dns));
        assert_eq!(
            domain_from_payload(&parsed, Some(AppProtocol::Dns)).as_deref(),
            Some("www.example.com")
        );

        let http = b"GET / HTTP/1.1\r\nHost: Example.COM:8080\r\n\r\n";
        let packet = ipv4_tcp(http, 40000, 80);
        let parsed = parse_packet(&packet).unwrap();
        assert_eq!(detect_app(&parsed), Some(AppProtocol::Http));
        assert_eq!(
            domain_from_payload(&parsed, Some(AppProtocol::Http)).as_deref(),
            Some("example.com")
        );

        let hello = tls_client_hello("secure.example.com");
        let packet = ipv4_tcp(&hello, 40000, 443);
        let parsed = parse_packet(&packet).unwrap();
        assert_eq!(detect_app(&parsed), Some(AppProtocol::Tls));
        assert_eq!(
            domain_from_payload(&parsed, Some(AppProtocol::Tls)).as_deref(),
            Some("secure.example.com")
        );

        let packet = ipv4_udp(&[0xc0], 40000, 443);
        let parsed = parse_packet(&packet).unwrap();
        assert_eq!(detect_app(&parsed), Some(AppProtocol::Quic));
    }

    #[test]
    fn capture_uses_dns_cache_for_domain_filter() {
        let cache = DnsCache::disabled();
        cache.store(
            "example.com",
            1,
            &[AnswerRecord {
                address: "93.184.216.34".parse().unwrap(),
                ttl: 300,
            }],
        );

        let mut capture = Capture::new(
            Some(Filter::parse("tcp and domain example.com").unwrap()),
            false,
        );
        let hit = capture
            .observe(&ipv4_tcp(b"", 40000, 443), Some(&cache))
            .unwrap();
        assert_eq!(hit.domains, ["example.com"]);
    }

    #[test]
    fn capture_without_filter_logs_only_tcp_udp() {
        let mut capture = Capture::new(None, false);
        assert!(capture.observe(&ipv4_tcp(b"", 1, 2), None).is_some());
        assert!(capture.observe(&ipv4_udp(b"", 1, 2), None).is_some());
        assert!(capture.observe(&ipv4_icmp(), None).is_none());
        assert!(!capture.per_packet());
    }

    #[test]
    fn suppresses_repeated_debug_logs_for_same_flow() {
        let mut capture = Capture::new(None, false);
        let packet = ipv4_tcp(b"hello", 40000, 443);
        assert!(capture.observe(&packet, None).unwrap().state_changed);
        assert!(!capture.observe(&packet, None).unwrap().state_changed);

        // 同一连接上识别出 TLS/域名后，元数据再次变化。
        let hello = tls_client_hello("secure.example.com");
        let packet = ipv4_tcp(&hello, 40000, 443);
        let changed = capture.observe(&packet, None).unwrap();
        assert!(changed.state_changed);
        assert_eq!(changed.app, Some(AppProtocol::Tls));
        assert_eq!(changed.domains, vec!["secure.example.com".to_owned()]);
    }

    #[test]
    fn per_packet_option_is_exposed() {
        assert!(Capture::new(None, true).per_packet());
    }

    #[test]
    fn capture_matches_tls_sni() {
        let hello = tls_client_hello("secure.example.com");
        let mut capture = Capture::new(
            Some(Filter::parse("app tls and domain secure.example.com").unwrap()),
            false,
        );
        assert!(
            capture
                .observe(&ipv4_tcp(&hello, 40000, 443), None)
                .is_some()
        );
    }

    #[test]
    fn accepts_hostnames_in_host_expression() {
        assert_eq!(
            Filter::parse("host Example.COM.").unwrap(),
            Filter::Host {
                direction: Direction::Any,
                target: HostTarget::Name("example.com".to_owned()),
            }
        );
        assert_eq!(
            Filter::parse("src host 1.2.3.4").unwrap(),
            Filter::Host {
                direction: Direction::Source,
                target: HostTarget::Addresses(vec!["1.2.3.4".parse().unwrap()]),
            }
        );
        assert!(Filter::parse("host 10.0.0.0/8").is_err());
    }

    #[tokio::test]
    async fn resolves_hostname_targets() {
        let resolved = Filter::parse("src host localhost")
            .unwrap()
            .resolve_hostnames()
            .await
            .unwrap();
        match resolved {
            Filter::Host {
                target: HostTarget::Addresses(addresses),
                ..
            } => {
                assert!(!addresses.is_empty());
                assert!(addresses.iter().any(|address| address.is_loopback()));
            }
            _ => panic!("host should resolve to addresses"),
        }
    }

    #[test]
    fn prunes_expired_flows() {
        let mut capture = Capture::new(None, false);
        let now = Instant::now();
        let key = FlowKey {
            protocol: Protocol::Tcp,
            source: "10.0.0.1".parse().unwrap(),
            source_port: 12345,
            destination: "1.1.1.1".parse().unwrap(),
            destination_port: 443,
        };
        capture.flows.insert(
            key,
            FlowState {
                app: None,
                domains: Vec::new(),
                process: None,
                process_checked: false,
                log_signature: None,
                expires_at: now - Duration::from_secs(1),
            },
        );
        let live_key = FlowKey {
            source_port: 12346,
            ..key
        };
        capture.flows.insert(live_key, FlowState::new(now));

        // 距上次清理超过 FLOW_TTL 时才会真正执行。
        capture.last_prune = now - FLOW_TTL;
        capture.prune_expired_flows(now);
        assert!(!capture.flows.contains_key(&key), "过期流应被清理");
        assert!(capture.flows.contains_key(&live_key), "未过期流应保留");
    }

    #[tokio::test]
    async fn resolves_nested_expressions() {
        let filter = Filter::parse("tcp and (src host 10.0.0.1 or dst host 93.184.216.34)")
            .unwrap()
            .resolve_hostnames()
            .await
            .unwrap();
        assert!(filter.matches(&packet_context(
            Protocol::Tcp,
            "10.0.0.1",
            12345,
            "93.184.216.34",
            443,
        )));
    }
}
