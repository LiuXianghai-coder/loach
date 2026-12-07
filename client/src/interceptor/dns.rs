//! DNS 查询拦截：把本地 DNS 查询经隧道交给服务端解析。
//!
//! 当 `[dns] mode = "server"` 时，客户端把发往 DNS 服务器的 UDP 查询
//! 原样转发给服务端，由服务端使用自己的上游 DNS 解析，再把响应封装回
//! UDP/IP 包写回 TUN。这样应用拿到的地址与「服务端视角」保持一致。

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use loach_common::protocol::{Message, TargetAddr};
use tokio::{sync::mpsc::UnboundedSender, time::timeout};
use tracing::{debug, warn};

use super::packet::ones_complement_sum;
use super::route::DirectRoutes;
use crate::mux::MuxPool;

use super::dns_cache::DnsCache;

/// 等待服务端 DNS 响应的超时时间。
const DNS_REPLY_TIMEOUT: Duration = Duration::from_secs(5);
/// 启动时解析直连域名的超时时间。
const DOMAIN_RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
/// 查询时直接向单个上游 DNS 解析直连域名的超时时间。
const DIRECT_QUERY_TIMEOUT: Duration = Duration::from_millis(1200);
const DNS_PORT: u16 = 53;
const DNS_HEADER_LEN: usize = 12;
const UDP_HEADER_LEN: usize = 8;
const UDP_PROTOCOL: u8 = 17;

/// AAAA 记录的 QTYPE。
const DNS_TYPE_AAAA: u16 = 28;
/// A 记录的 QTYPE。
const DNS_TYPE_A: u16 = 1;
/// IN 记录的 QCLASS。
const DNS_CLASS_IN: u16 = 1;
/// 直连域名应答的 TTL（秒）。
const DIRECT_TTL: u32 = 60;
/// 启动时解析出的地址可以复用多久。
///
/// 超过后改用查询时通过物理网卡重新解析，避免客户端长时间运行后继续使用
/// 已经漂移的地址。查询时解析不可用（非 Linux、无权限等）时会回退到服务端
/// 解析，因此过期不会导致域名无法访问。
const STARTUP_ADDRESS_TTL: Duration = Duration::from_secs(300);

/// 配置中的直连域名，以及启动时在本地解析出的地址。
///
/// 客户端在安装 TUN 路由前用系统解析器解析这些域名，因此拿到的始终是
/// 物理网络视角的地址。`dns.mode = "server"` 时：
///
/// - 查询名与配置域名完全相同时，直接使用启动时的解析结果应答；
/// - 查询名是配置域名的子域名时，地址无法在启动时预知，改为在查询时
///   通过物理网卡直接向本地 DNS 查询（见 [`DirectResolver`]），并为结果
///   安装绕过 TUN 的主机路由。
///
/// 早期实现把子域名也用配置域名的地址应答，导致 `*.example.com` 的子域名
/// 拿到父域名的地址（既错误，也无法直连）。
#[derive(Debug, Clone, Default)]
pub struct DirectDomains {
    /// 规范化后的配置域名，即使启动解析失败也保留，用于匹配查询。
    domains: Vec<String>,
    entries: Vec<DirectDomainEntry>,
}

#[derive(Debug, Clone)]
struct DirectDomainEntry {
    domain: String,
    addresses: Vec<IpAddr>,
    /// 启动时本地解析完成的时刻。
    resolved_at: Instant,
}

impl DirectDomains {
    /// 在本地解析所有直连域名；失败的域名只记录日志，不影响其他域名。
    pub async fn resolve(domains: &[String]) -> Self {
        let mut entries = Vec::new();
        for domain in domains {
            let resolved = timeout(
                DOMAIN_RESOLVE_TIMEOUT,
                tokio::net::lookup_host((domain.as_str(), 0)),
            )
            .await;
            match resolved {
                Ok(Ok(addrs)) => {
                    let mut addresses: Vec<IpAddr> = Vec::new();
                    for addr in addrs {
                        if !addresses.contains(&addr.ip()) {
                            addresses.push(addr.ip());
                        }
                    }
                    if addresses.is_empty() {
                        warn!(%domain, "直连域名没有解析出任何地址，将在查询时再解析");
                        continue;
                    }
                    debug!(%domain, ?addresses, "直连域名已在本地解析");
                    entries.push(DirectDomainEntry {
                        domain: domain.clone(),
                        addresses,
                        resolved_at: Instant::now(),
                    });
                }
                Ok(Err(error)) => {
                    warn!(%domain, %error, "直连域名本地解析失败，将在查询时再解析")
                }
                Err(_) => warn!(%domain, "直连域名本地解析超时，将在查询时再解析"),
            }
        }
        Self {
            domains: domains.to_vec(),
            entries,
        }
    }

    /// 汇总所有直连地址（去重），用于安装绕过 TUN 的主机路由。
    pub fn addresses(&self) -> Vec<IpAddr> {
        let mut addresses: Vec<IpAddr> = Vec::new();
        for entry in &self.entries {
            for addr in &entry.addresses {
                if !addresses.contains(addr) {
                    addresses.push(*addr);
                }
            }
        }
        addresses
    }

    /// 返回启动时已解析出的地址，仅当查询名与配置域名完全一致且结果未过期时。
    ///
    /// 子域名的地址无法在启动时预知，不能复用父域名的地址；过期后调用方
    /// 会改为在查询时重新解析，避免长期使用已经漂移的地址。
    fn startup_addresses_for(&self, name: &str) -> Option<&[IpAddr]> {
        let name = normalize_name(name);
        self.entries
            .iter()
            .find(|entry| entry.domain == name && entry.resolved_at.elapsed() < STARTUP_ADDRESS_TTL)
            .map(|entry| entry.addresses.as_slice())
    }

    /// 判断域名是否属于某个直连域名（含子域名）。
    pub fn matches(&self, name: &str) -> bool {
        let name = normalize_name(name);
        self.domains
            .iter()
            .any(|domain| domain_matches(&name, domain))
    }
}

/// DNS 名称规范化：小写并去掉末尾的点。
fn normalize_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// 判断 `name` 是否等于 `domain` 或是其子域名。
fn domain_matches(name: &str, domain: &str) -> bool {
    if name == domain {
        return true;
    }
    name.strip_suffix(domain)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

/// 单个上游 DNS 及其物理网卡。
#[derive(Debug, Clone, PartialEq, Eq)]
struct DirectUpstream {
    server: IpAddr,
    device: String,
}

/// 直连域名的查询时解析器。
///
/// `dns.mode = "server"` 时，发往 DNS 服务器的流量已被路由到 TUN，客户端
/// 自身的 `getaddrinfo` 也会被自己拦截，无法得到客户端视角的地址。这里
/// 把应用的原始 DNS 报文通过绑定到物理网卡（Linux `SO_BINDTODEVICE`）的
/// UDP 套接字直接发给上游 DNS，绕过 TUN，从而拿到物理网络视角的结果。
///
/// 非 Linux 平台暂时无法绑定物理网卡，`query` 直接返回 `None`，调用方会
/// 回退到经服务端解析并为结果安装直连路由。
#[derive(Debug, Clone, Default)]
pub struct DirectResolver {
    upstreams: Vec<DirectUpstream>,
}

impl DirectResolver {
    /// `upstreams` 为「DNS 服务器地址 + 物理网卡名」，必须在安装 TUN
    /// 路由之前采集。
    pub fn new(upstreams: Vec<(IpAddr, String)>) -> Self {
        let mut list: Vec<DirectUpstream> = Vec::new();
        for (server, device) in upstreams {
            if server.is_loopback() || server.is_unspecified() || device.trim().is_empty() {
                continue;
            }
            if !list.iter().any(|upstream| upstream.server == server) {
                list.push(DirectUpstream { server, device });
            }
        }
        Self { upstreams: list }
    }

    /// 通过物理网卡直接向上游 DNS 发送查询，返回原始 DNS 响应。
    ///
    /// 优先使用应用原本查询的 DNS 服务器，失败后依次尝试其他上游。
    pub async fn query(&self, payload: &[u8], preferred: IpAddr) -> Option<Vec<u8>> {
        if payload.len() < DNS_HEADER_LEN {
            return None;
        }
        let id = u16::from_be_bytes([payload[0], payload[1]]);
        let mut ordered: Vec<&DirectUpstream> = self
            .upstreams
            .iter()
            .filter(|upstream| upstream.server == preferred)
            .collect();
        ordered.extend(
            self.upstreams
                .iter()
                .filter(|upstream| upstream.server != preferred),
        );

        for upstream in ordered {
            let Some(response) = query_direct_upstream(upstream, payload).await else {
                continue;
            };
            // 只接受与查询 ID 一致、且确实是响应的报文，避免把陈旧的
            // 数据报交给应用。
            if response.len() >= DNS_HEADER_LEN
                && u16::from_be_bytes([response[0], response[1]]) == id
                && response[2] & 0x80 != 0
            {
                return Some(response);
            }
        }
        None
    }
}

/// 直接查询单个上游 DNS；不支持或失败时返回 `None`。
#[cfg(target_os = "linux")]
async fn query_direct_upstream(upstream: &DirectUpstream, payload: &[u8]) -> Option<Vec<u8>> {
    let socket = match direct_udp_socket(upstream) {
        Ok(socket) => socket,
        Err(error) => {
            debug!(
                server = %upstream.server,
                device = %upstream.device,
                %error,
                "无法创建直连 DNS 套接字（可能需要 root/CAP_NET_RAW）"
            );
            return None;
        }
    };
    let Ok(socket) = tokio::net::UdpSocket::from_std(socket) else {
        return None;
    };
    if let Err(error) = socket.send(payload).await {
        debug!(server = %upstream.server, %error, "直连域名 DNS 查询发送失败");
        return None;
    }

    let mut buffer = vec![0u8; 4096];
    match timeout(DIRECT_QUERY_TIMEOUT, socket.recv(&mut buffer)).await {
        Ok(Ok(length)) => {
            buffer.truncate(length);
            Some(buffer)
        }
        Ok(Err(error)) => {
            debug!(server = %upstream.server, %error, "直连域名 DNS 查询失败");
            None
        }
        Err(_) => {
            debug!(server = %upstream.server, "直连域名 DNS 查询超时");
            None
        }
    }
}

#[cfg(not(target_os = "linux"))]
async fn query_direct_upstream(_upstream: &DirectUpstream, _payload: &[u8]) -> Option<Vec<u8>> {
    None
}

/// 创建绑定到指定物理网卡的 UDP 套接字。
///
/// 必须设置 `SO_BINDTODEVICE`：DNS 服务器自身已被安装指向 TUN 的路由，
/// 不绑定物理网卡时查询会再次进入 TUN，形成回环。
#[cfg(target_os = "linux")]
fn direct_udp_socket(upstream: &DirectUpstream) -> std::io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};

    let domain = if upstream.server.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.bind_device(Some(upstream.device.as_bytes()))?;
    socket.set_nonblocking(true)?;
    let socket: std::net::UdpSocket = socket.into();
    socket.connect((upstream.server, DNS_PORT))?;
    Ok(socket)
}

/// 从 TUN 收到的 IP 包中解析出的 DNS 查询（UDP:53）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuery {
    /// 发起查询的本地地址。
    pub source: IpAddr,
    /// 原 DNS 服务器地址。
    pub destination: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
    /// DNS 报文（不含 UDP 头）。
    pub payload: Bytes,
    pub ipv4: bool,
}

/// 解析 IPv4/IPv6 的 UDP DNS 查询；其他包返回 `None`。
pub fn parse_query(packet: &[u8]) -> Option<DnsQuery> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => parse_ipv4(packet),
        Some(6) => parse_ipv6(packet),
        _ => None,
    }
}

fn parse_ipv4(packet: &[u8]) -> Option<DnsQuery> {
    if packet.len() < 20 {
        return None;
    }
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    if header_len < 20 || packet.len() < header_len + UDP_HEADER_LEN {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len < header_len + UDP_HEADER_LEN || total_len > packet.len() {
        return None;
    }
    if packet[9] != UDP_PROTOCOL {
        return None;
    }
    if u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff != 0 {
        return None;
    }

    let (source_port, destination_port, payload) = parse_udp(&packet[header_len..total_len])?;
    if destination_port != DNS_PORT {
        return None;
    }

    Some(DnsQuery {
        source: IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?)),
        destination: IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?)),
        source_port,
        destination_port,
        payload: Bytes::copy_from_slice(payload),
        ipv4: true,
    })
}

fn parse_ipv6(packet: &[u8]) -> Option<DnsQuery> {
    if packet.len() < 40 + UDP_HEADER_LEN {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if payload_len < UDP_HEADER_LEN || packet.len() < 40 + payload_len {
        return None;
    }
    // 暂时不处理带扩展头的 IPv6 报文。
    if packet[6] != UDP_PROTOCOL {
        return None;
    }

    let (source_port, destination_port, payload) = parse_udp(&packet[40..40 + payload_len])?;
    if destination_port != DNS_PORT {
        return None;
    }

    Some(DnsQuery {
        source: IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?)),
        destination: IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?)),
        source_port,
        destination_port,
        payload: Bytes::copy_from_slice(payload),
        ipv4: false,
    })
}

fn parse_udp(udp: &[u8]) -> Option<(u16, u16, &[u8])> {
    if udp.len() < UDP_HEADER_LEN {
        return None;
    }
    let source_port = u16::from_be_bytes([udp[0], udp[1]]);
    let destination_port = u16::from_be_bytes([udp[2], udp[3]]);
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp_len < UDP_HEADER_LEN || udp_len > udp.len() {
        return None;
    }
    let payload = &udp[UDP_HEADER_LEN..udp_len];
    if payload.len() < DNS_HEADER_LEN {
        return None;
    }
    Some((source_port, destination_port, payload))
}

/// 判断是否为需要过滤的 AAAA 查询；返回封装好的空 NOERROR 应答。
///
/// 当前代理只拦截 IPv4，服务端 DNS 返回的 AAAA 无法被代理。开启过滤后
/// 直接返回「无记录」应答，双栈应用会自然回退到 IPv4。
pub fn filtered_aaaa_packet(query: &DnsQuery) -> Option<Vec<u8>> {
    if question_type(&query.payload) != Some(DNS_TYPE_AAAA) {
        return None;
    }
    let response = empty_response(query)?;
    build_response(query, &response)
}

/// 问题区结束位置（QTYPE + QCLASS 之后）。
fn question_end(payload: &[u8]) -> Option<usize> {
    if payload.len() < DNS_HEADER_LEN {
        return None;
    }
    // 只处理单问题查询。
    if u16::from_be_bytes([payload[4], payload[5]]) != 1 {
        return None;
    }

    let mut index = DNS_HEADER_LEN;
    loop {
        let length = usize::from(*payload.get(index)?);
        if length == 0 {
            index += 1;
            break;
        }
        // 问题名不应使用压缩指针。
        if length & 0xc0 != 0 {
            return None;
        }
        index += 1 + length;
    }

    let end = index.checked_add(4)?; // QTYPE + QCLASS
    (end <= payload.len()).then_some(end)
}

fn question_type(payload: &[u8]) -> Option<u16> {
    question_type_and_class(payload).map(|(question_type, _)| question_type)
}

/// 读取第一个问题的 QTYPE 与 QCLASS；只支持单问题查询。
fn question_type_and_class(payload: &[u8]) -> Option<(u16, u16)> {
    let end = question_end(payload)?;
    Some((
        u16::from_be_bytes([payload[end - 4], payload[end - 3]]),
        u16::from_be_bytes([payload[end - 2], payload[end - 1]]),
    ))
}

/// DNS 响应头中的 RCODE（0 = NOERROR）。
fn response_rcode(payload: &[u8]) -> Option<u8> {
    payload.get(3).map(|flags| flags & 0x0f)
}

/// 构造「QR=1、RA=1、无记录」的 DNS 应答，保留原始 ID 与问题区。
fn empty_response(query: &DnsQuery) -> Option<Vec<u8>> {
    let payload = &query.payload;
    let end = question_end(payload)?;
    let query_flags = u16::from_be_bytes([payload[2], payload[3]]);
    let flags = 0x8000 | 0x0080 | (query_flags & 0x0100); // QR | RA | 保留 RD

    let mut response = Vec::with_capacity(end);
    response.extend_from_slice(&payload[0..2]); // ID
    response.extend_from_slice(&flags.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    response.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    response.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    response.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    response.extend_from_slice(&payload[DNS_HEADER_LEN..end]);
    Some(response)
}

/// 用已知地址构造 A/AAAA 应答，`ttl` 为写入答案记录的存活时间。
///
/// 只处理 QTYPE=A/AAAA、QCLASS=IN 的查询。地址列表中没有对应地址族时
/// 返回「NOERROR、无记录」，避免应用拿到未经直连路由的地址。
fn address_response(query: &DnsQuery, addresses: &[IpAddr], ttl: u32) -> Option<Vec<u8>> {
    let payload = &query.payload;
    let end = question_end(payload)?;
    let (question_type, question_class) = question_type_and_class(payload)?;
    if question_class != DNS_CLASS_IN || !matches!(question_type, DNS_TYPE_A | DNS_TYPE_AAAA) {
        return None;
    }

    let answers: Vec<IpAddr> = addresses
        .iter()
        .copied()
        .filter(|addr| match question_type {
            DNS_TYPE_A => addr.is_ipv4(),
            DNS_TYPE_AAAA => addr.is_ipv6(),
            _ => false,
        })
        .collect();

    let query_flags = u16::from_be_bytes([payload[2], payload[3]]);
    let flags = 0x8000 | 0x0080 | (query_flags & 0x0100); // QR | RA | 保留 RD
    let mut response = Vec::with_capacity(end + answers.len() * 28);
    response.extend_from_slice(&payload[0..2]); // ID
    response.extend_from_slice(&flags.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    response.extend_from_slice(&(answers.len() as u16).to_be_bytes()); // ANCOUNT
    response.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    response.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    response.extend_from_slice(&payload[DNS_HEADER_LEN..end]);
    for addr in answers {
        response.extend_from_slice(&[0xc0, 0x0c]); // 指向问题区的域名
        response.extend_from_slice(&question_type.to_be_bytes());
        response.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        response.extend_from_slice(&ttl.to_be_bytes());
        match addr {
            IpAddr::V4(ip) => {
                response.extend_from_slice(&4u16.to_be_bytes());
                response.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                response.extend_from_slice(&16u16.to_be_bytes());
                response.extend_from_slice(&ip.octets());
            }
        }
    }
    Some(response)
}

/// 把服务端返回的 DNS 响应封装成写回 TUN 的 UDP/IP 包。
pub fn build_response(query: &DnsQuery, response: &[u8]) -> Option<Vec<u8>> {
    if response.len() < DNS_HEADER_LEN {
        return None;
    }
    if UDP_HEADER_LEN + response.len() > usize::from(u16::MAX) {
        return None;
    }

    match (query.ipv4, query.source, query.destination) {
        (true, IpAddr::V4(source), IpAddr::V4(destination)) => {
            Some(wrap_ipv4(destination, source, query, response))
        }
        (false, IpAddr::V6(source), IpAddr::V6(destination)) => {
            Some(wrap_ipv6(destination, source, query, response))
        }
        _ => None,
    }
}

fn wrap_ipv4(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    query: &DnsQuery,
    response: &[u8],
) -> Vec<u8> {
    let udp_len = UDP_HEADER_LEN + response.len();
    let total_len = 20 + udp_len;
    let mut packet = vec![0u8; total_len];

    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = UDP_PROTOCOL;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    let header_checksum = ones_complement_sum(&packet[..20]);
    packet[10..12].copy_from_slice(&header_checksum.to_be_bytes());

    write_udp(query, response, &mut packet[20..]);
    let checksum = udp_checksum_v4(source, destination, &packet[20..]);
    packet[26..28].copy_from_slice(&checksum.to_be_bytes());
    packet
}

fn wrap_ipv6(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    query: &DnsQuery,
    response: &[u8],
) -> Vec<u8> {
    let udp_len = UDP_HEADER_LEN + response.len();
    let mut packet = vec![0u8; 40 + udp_len];

    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    packet[6] = UDP_PROTOCOL;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());

    write_udp(query, response, &mut packet[40..]);
    let checksum = udp_checksum_v6(source, destination, &packet[40..]);
    packet[46..48].copy_from_slice(&checksum.to_be_bytes());
    packet
}

fn write_udp(query: &DnsQuery, response: &[u8], udp: &mut [u8]) {
    let udp_len = udp.len() as u16;
    udp[0..2].copy_from_slice(&query.destination_port.to_be_bytes());
    udp[2..4].copy_from_slice(&query.source_port.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    udp[6..8].fill(0);
    udp[UDP_HEADER_LEN..].copy_from_slice(response);
}

fn udp_checksum_v4(source: Ipv4Addr, destination: Ipv4Addr, udp: &[u8]) -> u16 {
    let mut data = Vec::with_capacity(12 + udp.len());
    data.extend_from_slice(&source.octets());
    data.extend_from_slice(&destination.octets());
    data.push(0);
    data.push(UDP_PROTOCOL);
    data.extend_from_slice(&(udp.len() as u16).to_be_bytes());
    data.extend_from_slice(udp);
    match ones_complement_sum(&data) {
        0 => 0xffff,
        checksum => checksum,
    }
}

fn udp_checksum_v6(source: Ipv6Addr, destination: Ipv6Addr, udp: &[u8]) -> u16 {
    let mut data = Vec::with_capacity(40 + udp.len());
    data.extend_from_slice(&source.octets());
    data.extend_from_slice(&destination.octets());
    data.extend_from_slice(&(udp.len() as u32).to_be_bytes());
    data.extend_from_slice(&[0, 0, 0, UDP_PROTOCOL]);
    data.extend_from_slice(udp);
    match ones_complement_sum(&data) {
        0 => 0xffff,
        checksum => checksum,
    }
}

/// 直连域名查询所需的上下文。
pub struct DirectAccess<'a> {
    /// 配置的直连域名及启动时解析出的地址。
    pub domains: &'a DirectDomains,
    /// 通过物理网卡直接查询上游 DNS 的解析器。
    pub resolver: &'a DirectResolver,
    /// 为查询结果动态添加绕过路由。
    pub routes: &'a DirectRoutes,
}

/// 拦截一个 DNS 查询：打开 mux stream、转发查询并把响应写回 TUN。
pub async fn forward(
    query: DnsQuery,
    pool: &MuxPool,
    tun_tx: &UnboundedSender<Vec<u8>>,
    mtu: usize,
    filter_aaaa: bool,
    direct_access: DirectAccess<'_>,
    cache: Option<&DnsCache>,
) -> Result<()> {
    let question = loach_common::dns::question_name(&query.payload)
        .unwrap_or_else(|| "<invalid dns query>".to_owned());
    let direct = direct_access.domains.matches(&question);
    if filter_aaaa {
        if let Some(packet) = filtered_aaaa_packet(&query) {
            if packet.len() <= mtu {
                tun_tx
                    .send(packet)
                    .context("failed to queue dns response")?;
                debug!(
                    server = %query.destination,
                    %question,
                    "已过滤 AAAA 查询，返回空应答"
                );
                return Ok(());
            }
            debug!(
                server = %query.destination,
                %question,
                len = packet.len(),
                mtu,
                "AAAA 空应答超过 TUN MTU，改为请求服务端"
            );
        }
    }

    // 直连域名：避免把查询交给服务端后拿到无法直连的地址。
    // - 与配置完全同名的域名使用启动时的本地解析结果；
    // - 子域名的地址无法预知，改为查询时通过物理网卡直接向本地 DNS 解析，
    //   并为结果添加绕过 TUN 的主机路由。
    if direct {
        if let Some(addresses) = direct_access.domains.startup_addresses_for(&question) {
            if let Some(response) = address_response(&query, addresses, DIRECT_TTL) {
                match build_response(&query, &response) {
                    Some(packet) if packet.len() <= mtu => {
                        tun_tx
                            .send(packet)
                            .context("failed to queue dns response")?;
                        debug!(
                            server = %query.destination,
                            %question,
                            ?addresses,
                            "直连域名：已用启动时的本地解析地址回应 DNS 查询"
                        );
                        return Ok(());
                    }
                    Some(packet) => debug!(
                        server = %query.destination,
                        %question,
                        len = packet.len(),
                        mtu,
                        "直连域名的 DNS 应答超过 TUN MTU，改为请求服务端"
                    ),
                    None => debug!(
                        server = %query.destination,
                        %question,
                        "直连域名的 DNS 应答无效，改为请求服务端"
                    ),
                }
            }
        }

        if let Some(response) = direct_access
            .resolver
            .query(&query.payload, query.destination)
            .await
        {
            let addresses = loach_common::dns::answer_addresses(&response);
            let added = add_direct_routes(direct_access.routes, &addresses).await;
            match build_response(&query, &response) {
                Some(packet) if packet.len() <= mtu => {
                    tun_tx
                        .send(packet)
                        .context("failed to queue dns response")?;
                    debug!(
                        server = %query.destination,
                        %question,
                        ?addresses,
                        routes = added,
                        "直连域名：已通过物理网卡直接解析并添加直连路由"
                    );
                    return Ok(());
                }
                Some(packet) => debug!(
                    server = %query.destination,
                    %question,
                    len = packet.len(),
                    mtu,
                    "直连域名的本地 DNS 应答超过 TUN MTU，改为请求服务端"
                ),
                None => debug!(
                    server = %query.destination,
                    %question,
                    "直连域名的本地 DNS 应答无效，改为请求服务端"
                ),
            }
        } else {
            debug!(
                server = %query.destination,
                %question,
                "直连域名无法在本地直接解析，改为请求服务端"
            );
        }
    }

    // 缓存命中：直接用服务端上一次解析出的地址应答，省去一次隧道往返。
    // 直连域名不查缓存：缓存是服务端视角的结果，且命中时不会安装
    // 绕过 TUN 的主机路由，会把流量带回代理。
    if !direct {
        if let Some(cache) = cache {
            if let Some((question_type, question_class)) = question_type_and_class(&query.payload) {
                if question_class == DNS_CLASS_IN
                    && matches!(question_type, DNS_TYPE_A | DNS_TYPE_AAAA)
                {
                    if let Some(cached) = cache.lookup(&question, question_type) {
                        if let Some(response) =
                            address_response(&query, &cached.addresses, cached.ttl)
                        {
                            match build_response(&query, &response) {
                                Some(packet) if packet.len() <= mtu => {
                                    tun_tx
                                        .send(packet)
                                        .context("failed to queue dns response")?;
                                    debug!(
                                        server = %query.destination,
                                        %question,
                                        addresses = ?cached.addresses,
                                        ttl = cached.ttl,
                                        "DNS 缓存命中，已直接应答"
                                    );
                                    return Ok(());
                                }
                                Some(packet) => debug!(
                                    server = %query.destination,
                                    %question,
                                    len = packet.len(),
                                    mtu,
                                    "缓存的 DNS 应答超过 TUN MTU，改为请求服务端"
                                ),
                                None => debug!(
                                    server = %query.destination,
                                    %question,
                                    "缓存的 DNS 应答无效，改为请求服务端"
                                ),
                            }
                        }
                    }
                }
            }
        }
    }

    debug!(
        server = %query.destination,
        port = query.destination_port,
        %question,
        "拦截到 DNS 查询，交给服务端解析"
    );
    let tunnel = pool
        .connect(TargetAddr::Dns)
        .await
        .context("failed to connect server for dns")?;
    let mut framed = tunnel.into_inner();

    framed
        .send(Message::Data(query.payload.clone()))
        .await
        .context("failed to send dns query")?;

    match timeout(DNS_REPLY_TIMEOUT, framed.next()).await {
        Ok(Some(Ok(Message::Data(response)))) => {
            let answers = loach_common::dns::answer_addresses(&response);
            // 直连域名：即使用服务端视角的地址兜底，也要为结果安装绕过
            // TUN 的主机路由，避免应用拿到的地址继续经过代理。
            let routes = if direct {
                add_direct_routes(direct_access.routes, &answers).await
            } else {
                0
            };
            // 只缓存 NOERROR 的 A/AAAA 查询结果；其他响应（如 NXDOMAIN）
            // 仍每次回源，避免把临时故障固化在本地。直连域名不缓存：
            // 缓存命中时不会安装直连路由。
            if !direct {
                if let Some(cache) = cache {
                    if response_rcode(&response) == Some(0) {
                        if let Some((question_type, question_class)) =
                            question_type_and_class(&query.payload)
                        {
                            if question_class == DNS_CLASS_IN
                                && matches!(question_type, DNS_TYPE_A | DNS_TYPE_AAAA)
                            {
                                let records = loach_common::dns::answer_records(&response);
                                if !records.is_empty() {
                                    cache.store(&question, question_type, &records);
                                }
                            }
                        }
                    }
                }
            }
            match build_response(&query, &response) {
                Some(packet) if packet.len() <= mtu => {
                    tun_tx
                        .send(packet)
                        .context("failed to queue dns response")?;
                    debug!(
                        server = %query.destination,
                        %question,
                        ?answers,
                        routes,
                        "已向 TUN 写入 DNS 响应"
                    );
                }
                Some(packet) => debug!(
                    server = %query.destination,
                    %question,
                    ?answers,
                    len = packet.len(),
                    mtu,
                    "DNS 响应超过 TUN MTU，已丢弃"
                ),
                None => debug!(
                    server = %query.destination,
                    %question,
                    ?answers,
                    "服务端返回的 DNS 响应无效"
                ),
            }
        }
        Ok(Some(Ok(Message::Close))) | Ok(None) => {
            debug!(server = %query.destination, %question, "服务端未返回 DNS 响应")
        }
        Ok(Some(Ok(other))) => debug!(
            server = %query.destination,
            %question,
            ?other,
            "收到意外的 DNS 隧道帧"
        ),
        Ok(Some(Err(error))) => return Err(error).context("failed to decode dns response"),
        Err(_) => debug!(server = %query.destination, %question, "等待 DNS 响应超时"),
    }

    Ok(())
}

/// 为 DNS 应答中的地址添加绕过 TUN 的主机路由，返回新增的路由数量。
///
/// 添加路由需要执行 `ip`/PowerShell 命令，放到阻塞线程池，避免拖慢
/// 异步运行时。
async fn add_direct_routes(routes: &DirectRoutes, addresses: &[IpAddr]) -> usize {
    let routes = routes.clone();
    let addresses = addresses.to_vec();
    tokio::task::spawn_blocking(move || {
        let mut added = 0;
        for addr in addresses {
            if routes.add_host(addr) {
                added += 1;
            }
        }
        added
    })
    .await
    .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dns_payload_for(qtype: u16) -> Vec<u8> {
        // 最小 DNS 查询头：ID=0x1234, flags=0x0100, QDCOUNT=1
        let mut payload = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        payload.extend_from_slice(b"\x05loach\x04test\x00");
        payload.extend_from_slice(&qtype.to_be_bytes());
        payload.extend_from_slice(&[0x00, 0x01]); // QCLASS=IN
        payload
    }

    fn dns_payload() -> Vec<u8> {
        dns_payload_for(1)
    }

    fn query_with_type(qtype: u16) -> DnsQuery {
        DnsQuery {
            source: "10.88.0.1".parse().unwrap(),
            destination: "8.8.8.8".parse().unwrap(),
            source_port: 40000,
            destination_port: DNS_PORT,
            payload: Bytes::from(dns_payload_for(qtype)),
            ipv4: true,
        }
    }

    fn ipv4_query_packet() -> Vec<u8> {
        let payload = dns_payload();
        let udp_len = UDP_HEADER_LEN + payload.len();
        let total_len = 20 + udp_len;
        let mut packet = vec![0u8; total_len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = UDP_PROTOCOL;
        packet[12..16].copy_from_slice(&[10, 88, 0, 1]);
        packet[16..20].copy_from_slice(&[8, 8, 8, 8]);
        packet[20..22].copy_from_slice(&40000u16.to_be_bytes());
        packet[22..24].copy_from_slice(&DNS_PORT.to_be_bytes());
        packet[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
        packet[28..].copy_from_slice(&payload);
        packet
    }

    fn ipv6_query_packet() -> Vec<u8> {
        let payload = dns_payload();
        let udp_len = UDP_HEADER_LEN + payload.len();
        let mut packet = vec![0u8; 40 + udp_len];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        packet[6] = UDP_PROTOCOL;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&"fd00::1".parse::<Ipv6Addr>().unwrap().octets());
        packet[24..40].copy_from_slice(&"2001:db8::53".parse::<Ipv6Addr>().unwrap().octets());
        packet[40..42].copy_from_slice(&40000u16.to_be_bytes());
        packet[42..44].copy_from_slice(&DNS_PORT.to_be_bytes());
        packet[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
        packet[48..].copy_from_slice(&payload);
        packet
    }

    #[test]
    fn parses_ipv4_dns_query() {
        let query = parse_query(&ipv4_query_packet()).unwrap();
        assert_eq!(query.source, "10.88.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(query.destination, "8.8.8.8".parse::<IpAddr>().unwrap());
        assert_eq!(query.source_port, 40000);
        assert_eq!(query.destination_port, DNS_PORT);
        assert!(query.ipv4);
        assert_eq!(&query.payload[..], &dns_payload()[..]);
    }

    #[test]
    fn parses_ipv6_dns_query() {
        let query = parse_query(&ipv6_query_packet()).unwrap();
        assert_eq!(query.source, "fd00::1".parse::<IpAddr>().unwrap());
        assert_eq!(query.destination, "2001:db8::53".parse::<IpAddr>().unwrap());
        assert!(!query.ipv4);
    }

    #[test]
    fn ignores_non_dns_packets() {
        let mut tcp = ipv4_query_packet();
        tcp[9] = 6;
        assert!(parse_query(&tcp).is_none());

        let mut wrong_port = ipv4_query_packet();
        wrong_port[22..24].copy_from_slice(&5353u16.to_be_bytes());
        assert!(parse_query(&wrong_port).is_none());

        assert!(parse_query(&[]).is_none());
    }

    #[test]
    fn builds_valid_ipv4_response() {
        let query = parse_query(&ipv4_query_packet()).unwrap();
        let response = dns_payload();
        let packet = build_response(&query, &response).unwrap();

        assert_eq!(packet[9], UDP_PROTOCOL);
        assert_eq!(packet[8], 64);
        assert_eq!(
            &packet[12..16],
            &[8, 8, 8, 8],
            "source should be the dns server"
        );
        assert_eq!(
            &packet[16..20],
            &[10, 88, 0, 1],
            "destination should be local"
        );
        assert_eq!(u16::from_be_bytes([packet[20], packet[21]]), DNS_PORT);
        assert_eq!(u16::from_be_bytes([packet[22], packet[23]]), 40000);
        assert_eq!(&packet[28..], &response[..]);
        assert_eq!(
            ones_complement_sum(&packet[..20]),
            0,
            "IPv4 header checksum"
        );

        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&packet[12..20]);
        pseudo.push(0);
        pseudo.push(UDP_PROTOCOL);
        pseudo.extend_from_slice(&packet[24..26]);
        pseudo.extend_from_slice(&packet[20..]);
        assert_eq!(ones_complement_sum(&pseudo), 0, "UDP checksum");
    }

    #[test]
    fn builds_valid_ipv6_response() {
        let query = parse_query(&ipv6_query_packet()).unwrap();
        let response = dns_payload();
        let packet = build_response(&query, &response).unwrap();

        assert_eq!(packet[6], UDP_PROTOCOL);
        assert_eq!(packet[7], 64);
        assert_eq!(
            &packet[8..24],
            &"2001:db8::53".parse::<Ipv6Addr>().unwrap().octets()
        );
        assert_eq!(
            &packet[24..40],
            &"fd00::1".parse::<Ipv6Addr>().unwrap().octets()
        );
        assert_eq!(u16::from_be_bytes([packet[40], packet[41]]), DNS_PORT);
        assert_eq!(u16::from_be_bytes([packet[42], packet[43]]), 40000);

        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&packet[8..40]);
        pseudo.extend_from_slice(&[0, 0]);
        pseudo.extend_from_slice(&packet[44..46]);
        pseudo.extend_from_slice(&[0, 0, 0, UDP_PROTOCOL]);
        pseudo.extend_from_slice(&packet[40..]);
        assert_eq!(ones_complement_sum(&pseudo), 0, "UDP checksum");
    }

    #[test]
    fn rejects_invalid_responses() {
        let query = parse_query(&ipv4_query_packet()).unwrap();
        assert!(build_response(&query, &[]).is_none());
        assert!(build_response(&query, &[0u8; 11]).is_none());
    }

    #[test]
    fn filters_only_aaaa_queries() {
        assert!(filtered_aaaa_packet(&query_with_type(DNS_TYPE_AAAA)).is_some());
        assert!(filtered_aaaa_packet(&query_with_type(1)).is_none());
    }

    #[test]
    fn matches_direct_domains_including_subdomains() {
        let direct = DirectDomains {
            domains: vec!["example.com".to_owned(), "sub.example.com".to_owned()],
            entries: vec![
                DirectDomainEntry {
                    domain: "example.com".to_owned(),
                    addresses: vec!["1.2.3.4".parse().unwrap()],
                    resolved_at: Instant::now(),
                },
                DirectDomainEntry {
                    domain: "sub.example.com".to_owned(),
                    addresses: vec!["5.6.7.8".parse().unwrap()],
                    resolved_at: Instant::now(),
                },
            ],
        };

        // 只有与配置完全同名的查询才使用启动时的解析结果；子域名必须
        // 在查询时重新解析，不能复用父域名的地址。
        assert_eq!(
            direct.startup_addresses_for("example.com"),
            Some(&["1.2.3.4".parse().unwrap()][..])
        );
        assert_eq!(
            direct.startup_addresses_for("WWW.Example.COM."),
            None,
            "子域名不能复用父域名的地址"
        );
        assert_eq!(
            direct.startup_addresses_for("sub.example.com"),
            Some(&["5.6.7.8".parse().unwrap()][..])
        );
        assert_eq!(
            direct.startup_addresses_for("a.sub.example.com"),
            None,
            "子域名不能复用父域名的地址"
        );
        assert!(direct.matches("example.com"));
        assert!(direct.matches("WWW.Example.COM."));
        assert!(direct.matches("a.sub.example.com"));
        assert!(!direct.matches("badexample.com"));
        assert!(!direct.matches("example.com.evil.com"));
        assert!(!direct.matches("com"));

        let mut addresses = direct.addresses();
        addresses.sort();
        assert_eq!(
            addresses,
            vec![
                "1.2.3.4".parse::<IpAddr>().unwrap(),
                "5.6.7.8".parse::<IpAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn expires_startup_addresses_after_ttl() {
        let entry = |resolved_at| DirectDomainEntry {
            domain: "example.com".to_owned(),
            addresses: vec!["1.2.3.4".parse().unwrap()],
            resolved_at,
        };
        let fresh = DirectDomains {
            domains: vec!["example.com".to_owned()],
            entries: vec![entry(Instant::now())],
        };
        assert!(fresh.startup_addresses_for("example.com").is_some());

        let stale = DirectDomains {
            domains: vec!["example.com".to_owned()],
            entries: vec![entry(
                Instant::now()
                    .checked_sub(STARTUP_ADDRESS_TTL + Duration::from_secs(1))
                    .expect("test instant should be representable"),
            )],
        };
        assert!(
            stale.startup_addresses_for("example.com").is_none(),
            "过期的启动解析结果必须重新解析"
        );
        // 域名匹配本身不受过期影响，仍会走查询时解析。
        assert!(stale.matches("example.com"));
    }

    #[test]
    fn matches_configured_domains_even_without_startup_addresses() {
        // 启动解析失败时仍要能识别直连域名，查询时再尝试本地解析。
        let direct = DirectDomains {
            domains: vec!["corp.internal".to_owned()],
            entries: Vec::new(),
        };

        assert!(direct.matches("corp.internal"));
        assert!(direct.matches("api.corp.internal"));
        assert!(direct.startup_addresses_for("corp.internal").is_none());
        assert!(direct.addresses().is_empty());
    }

    #[test]
    fn filters_unusable_direct_upstreams() {
        let resolver = DirectResolver::new(vec![
            ("192.168.1.1".parse().unwrap(), "wlp2s0".to_owned()),
            ("192.168.1.1".parse().unwrap(), "wlp2s0".to_owned()),
            ("127.0.0.53".parse().unwrap(), "lo".to_owned()),
            ("8.8.8.8".parse().unwrap(), "   ".to_owned()),
            ("0.0.0.0".parse().unwrap(), "wlp2s0".to_owned()),
        ]);

        assert_eq!(
            resolver.upstreams,
            vec![DirectUpstream {
                server: "192.168.1.1".parse().unwrap(),
                device: "wlp2s0".to_owned(),
            }]
        );
    }

    #[test]
    fn answers_direct_domains_with_local_addresses() {
        let ipv4: IpAddr = "1.2.3.4".parse().unwrap();
        let ipv6: IpAddr = "2001:db8::1".parse().unwrap();

        let response =
            address_response(&query_with_type(DNS_TYPE_A), &[ipv4, ipv6], DIRECT_TTL).unwrap();
        assert_eq!(
            loach_common::dns::answer_addresses(&response),
            vec![ipv4],
            "A 查询只返回 IPv4 地址"
        );
        assert_eq!(&response[0..2], &[0x12, 0x34], "transaction id preserved");
        let flags = u16::from_be_bytes([response[2], response[3]]);
        assert_eq!(flags & 0x8000, 0x8000, "QR");
        assert_eq!(flags & 0x0080, 0x0080, "RA");
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1, "ANCOUNT");

        let response =
            address_response(&query_with_type(DNS_TYPE_AAAA), &[ipv4, ipv6], DIRECT_TTL).unwrap();
        assert_eq!(
            loach_common::dns::answer_addresses(&response),
            vec![ipv6],
            "AAAA 查询只返回 IPv6 地址"
        );

        // 没有对应地址族时返回 NOERROR、无记录，而不是把查询交给服务端。
        let response = address_response(&query_with_type(DNS_TYPE_A), &[ipv6], DIRECT_TTL).unwrap();
        assert!(loach_common::dns::answer_addresses(&response).is_empty());
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0, "ANCOUNT");
        assert_eq!(response[3] & 0x0f, 0, "NOERROR");
    }

    #[test]
    fn ignores_non_address_queries_for_direct_domains() {
        let addresses = [IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))];
        // QTYPE=HTTPS(65)
        assert!(address_response(&query_with_type(65), &addresses, DIRECT_TTL).is_none());
    }

    #[test]
    fn builds_valid_direct_response_packet() {
        let query = parse_query(&ipv4_query_packet()).unwrap();
        let response = address_response(&query, &["1.2.3.4".parse().unwrap()], DIRECT_TTL).unwrap();
        let packet = build_response(&query, &response).unwrap();

        assert_eq!(packet[9], UDP_PROTOCOL);
        assert_eq!(&packet[12..16], &[8, 8, 8, 8]);
        assert_eq!(&packet[16..20], &[10, 88, 0, 1]);
        assert_eq!(&packet[28..], &response[..]);

        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&packet[12..20]);
        pseudo.push(0);
        pseudo.push(UDP_PROTOCOL);
        pseudo.extend_from_slice(&packet[24..26]);
        pseudo.extend_from_slice(&packet[20..]);
        assert_eq!(ones_complement_sum(&pseudo), 0, "UDP checksum");
    }

    #[test]
    fn builds_empty_aaaa_response() {
        let query = query_with_type(DNS_TYPE_AAAA);
        let packet = filtered_aaaa_packet(&query).unwrap();

        assert_eq!(packet[9], UDP_PROTOCOL);
        let udp_len = usize::from(u16::from_be_bytes([packet[24], packet[25]]));
        let dns = &packet[28..20 + udp_len];

        assert_eq!(&dns[0..2], &[0x12, 0x34], "transaction id preserved");
        let flags = u16::from_be_bytes([dns[2], dns[3]]);
        assert_eq!(flags & 0x8000, 0x8000, "QR");
        assert_eq!(flags & 0x0080, 0x0080, "RA");
        assert_eq!(flags & 0x000f, 0, "NOERROR");
        assert_eq!(u16::from_be_bytes([dns[4], dns[5]]), 1, "QDCOUNT");
        assert_eq!(u16::from_be_bytes([dns[6], dns[7]]), 0, "ANCOUNT");
        assert_eq!(u16::from_be_bytes([dns[10], dns[11]]), 0, "ARCOUNT");
        assert_eq!(
            &dns[DNS_HEADER_LEN..],
            &query.payload[DNS_HEADER_LEN..],
            "question section preserved"
        );

        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&packet[12..20]);
        pseudo.push(0);
        pseudo.push(UDP_PROTOCOL);
        pseudo.extend_from_slice(&packet[24..26]);
        pseudo.extend_from_slice(&packet[20..20 + udp_len]);
        assert_eq!(ones_complement_sum(&pseudo), 0, "UDP checksum");
    }
}
