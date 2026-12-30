//! DNS 查询拦截：把本地 DNS 查询经隧道交给服务端解析。
//!
//! 当 `[dns] mode = "server"` 时，客户端把发往 DNS 服务器的 UDP 查询
//! 原样转发给服务端，由服务端使用自己的上游 DNS 解析，再把响应封装回
//! UDP/IP 包写回 TUN。这样应用拿到的地址与「服务端视角」保持一致。

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use loach_common::protocol::{Message, TargetAddr};
use tokio::{sync::mpsc::UnboundedSender, time::timeout};
use tracing::{debug, warn};

use super::packet::ones_complement_sum;
use crate::domain::DomainPatterns;
use crate::mux::MuxPool;

use super::dns_cache::DnsCache;

/// 等待服务端 DNS 响应的超时时间。
///
/// 高延迟/丢包链路下 TCP 重传可能让响应晚到数秒；与 glibc 默认的两次 5 秒
/// 尝试大致对齐，避免过早放弃服务端仍在返回的应答。
const DNS_REPLY_TIMEOUT: Duration = Duration::from_secs(10);
/// 查询时直接向单个上游 DNS 解析直连域名的超时时间。
///
/// 本地 DNS 抖动或链路拥塞时 1s 级的超时会导致直连域名偶发 SERVFAIL，
/// 这里放宽到 3s；失败后仍会依次尝试其他上游。
const DIRECT_QUERY_TIMEOUT: Duration = Duration::from_secs(3);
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
/// 单个上游 DNS 及其物理网卡。
#[derive(Debug, Clone, PartialEq, Eq)]
struct DirectUpstream {
    server: SocketAddr,
    device: String,
}

/// 直连域名的本地查询解析器。
///
/// `dns.mode = "server"` 时，发往 DNS 服务器的流量已被路由到 TUN，客户端
/// 自身的 `getaddrinfo` 也会被自己拦截，无法得到客户端视角的地址。这里
/// 把应用的原始 DNS 报文通过绑定到物理网卡（Linux `SO_BINDTODEVICE`）的
/// UDP 套接字直接发给客户端可达的上游 DNS（`dns.local_upstream` 或系统
/// DNS），绕过 TUN，从而拿到物理网络视角的结果。
///
/// 非 Linux 平台暂时无法绑定物理网卡，`query` 直接返回 `None`；调用方会
/// 返回 SERVFAIL，而不是把不可信/不可直连的地址用于直连。
#[derive(Debug, Clone, Default)]
pub struct LocalResolver {
    upstreams: Vec<DirectUpstream>,
}

impl LocalResolver {
    /// `upstreams` 为「DNS 服务器地址 + 物理网卡名」，必须在安装 TUN
    /// 路由之前采集。
    pub fn new(upstreams: Vec<(SocketAddr, String)>) -> Self {
        let mut list: Vec<DirectUpstream> = Vec::new();
        for (server, device) in upstreams {
            if server.ip().is_loopback() || server.ip().is_unspecified() || device.trim().is_empty()
            {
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
            .filter(|upstream| upstream.server.ip() == preferred)
            .collect();
        ordered.extend(
            self.upstreams
                .iter()
                .filter(|upstream| upstream.server.ip() != preferred),
        );

        for upstream in ordered {
            let Some(response) = query_direct_upstream(upstream, payload).await else {
                continue;
            };
            // 只接受与查询 ID 一致、且确实是响应的报文，避免把陈旧的
            // 数据报交给应用。
            if valid_dns_response(&response, id) {
                return Some(response);
            }
        }
        None
    }
}

/// 客户端自身解析（`route.exclude_domains`）使用的解析器。
///
/// 两条路径都不要求客户端能直连服务端配置的 DNS：
/// - [`InternalResolver::Local`]：通过物理网卡查询客户端可达的本地/DNS；
/// - [`InternalResolver::Tunnel`]：把 DNS 查询经既有隧道发给服务端，由服务端
///   使用自己的 `[dns] upstream` 解析，客户端拿到地址后仍走物理网卡直连。
#[derive(Clone)]
pub enum InternalResolver {
    Local(LocalResolver),
    Tunnel(Arc<MuxPool>),
}

impl InternalResolver {
    /// 返回解析来源，用于日志。
    pub fn source(&self) -> &'static str {
        match self {
            InternalResolver::Local(_) => "local",
            InternalResolver::Tunnel(_) => "server",
        }
    }

    /// 解析一个原始 DNS 查询，返回原始 DNS 响应。
    pub async fn query(&self, payload: &[u8], preferred: IpAddr) -> Option<Vec<u8>> {
        match self {
            InternalResolver::Local(resolver) => resolver.query(payload, preferred).await,
            InternalResolver::Tunnel(pool) => query_via_tunnel(pool, payload).await,
        }
    }
}

/// 校验 DNS 响应与查询的事务 ID 一致且设置了 QR 位。
fn valid_dns_response(response: &[u8], id: u16) -> bool {
    response.len() >= DNS_HEADER_LEN
        && u16::from_be_bytes([response[0], response[1]]) == id
        && response[2] & 0x80 != 0
}

/// 经隧道向服务端发送 DNS 查询，复用 `TargetAddr::Dns` 请求/响应协议。
async fn query_via_tunnel(pool: &MuxPool, payload: &[u8]) -> Option<Vec<u8>> {
    if payload.len() < DNS_HEADER_LEN {
        return None;
    }
    let id = u16::from_be_bytes([payload[0], payload[1]]);
    let result = timeout(DNS_REPLY_TIMEOUT, async {
        let tunnel = pool
            .connect(TargetAddr::Dns)
            .await
            .context("failed to connect server for dns")?;
        let mut framed = tunnel.into_inner();
        framed
            .send(Message::Data(Bytes::copy_from_slice(payload)))
            .await
            .context("failed to send dns query")?;
        match framed.next().await {
            Some(Ok(Message::Data(response))) => Ok(response.to_vec()),
            Some(Ok(Message::Close)) | None => {
                bail!("server closed dns session without response")
            }
            Some(Ok(other)) => bail!("unexpected dns tunnel frame: {other:?}"),
            Some(Err(error)) => Err(error).context("failed to decode dns response"),
        }
    })
    .await;

    match result {
        Ok(Ok(response)) if valid_dns_response(&response, id) => Some(response),
        Ok(Ok(_)) => {
            debug!("服务端返回的 DNS 响应与查询不匹配，已忽略");
            None
        }
        Ok(Err(error)) => {
            let error = loach_common::error::format_chain(error.chain());
            debug!(%error, "经隧道解析直连域名失败");
            None
        }
        Err(_) => {
            debug!("等待服务端 DNS 响应超时");
            None
        }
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
    socket.connect(upstream.server)?;
    Ok(socket)
}

/// 构造单问题 DNS 查询报文。
fn build_query(id: u16, host: &str, qtype: u16) -> Result<Vec<u8>> {
    let host = host.trim().trim_end_matches('.');
    if host.is_empty() {
        bail!("host name must not be empty");
    }
    let mut payload = Vec::with_capacity(DNS_HEADER_LEN + host.len() + 6);
    payload.extend_from_slice(&id.to_be_bytes());
    payload.extend_from_slice(&[0x01, 0x00]); // RD
    payload.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    payload.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("invalid host name `{host}`");
        }
        payload.push(label.len() as u8);
        payload.extend_from_slice(label.as_bytes());
    }
    payload.push(0);
    payload.extend_from_slice(&qtype.to_be_bytes());
    payload.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    Ok(payload)
}

/// 向单个上游发送一次 DNS 查询并校验响应。
async fn query_upstream_once(upstream: SocketAddr, payload: Vec<u8>, id: u16) -> Result<Vec<u8>> {
    let bind = if upstream.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = tokio::net::UdpSocket::bind(bind)
        .await
        .context("failed to bind dns socket")?;
    socket
        .connect(upstream)
        .await
        .with_context(|| format!("failed to connect dns upstream {upstream}"))?;
    socket
        .send(&payload)
        .await
        .context("failed to send dns query")?;
    let mut buffer = vec![0u8; 4096];
    let read = timeout(DIRECT_QUERY_TIMEOUT, socket.recv(&mut buffer))
        .await
        .context("timed out waiting for dns response")?
        .context("failed to receive dns response")?;
    if read < DNS_HEADER_LEN {
        bail!("dns response too short: {read} bytes");
    }
    if u16::from_be_bytes([buffer[0], buffer[1]]) != id {
        bail!("dns response transaction id mismatch");
    }
    if buffer[2] & 0x80 == 0 {
        bail!("dns response missing QR flag");
    }
    buffer.truncate(read);
    Ok(buffer)
}

/// 使用显式配置的上游 DNS 解析主机名（A/AAAA），返回带端口的地址列表。
///
/// 该函数使用普通 UDP 套接字，必须在安装 TUN 路由之前调用（此时查询
/// 直接走物理网络），用于解析服务端地址和 `capture.filter` 中的主机名。
/// 查询失败时依次尝试下一个上游。
pub async fn resolve_with_upstreams(
    host: &str,
    port: u16,
    upstreams: &[SocketAddr],
) -> Result<Vec<SocketAddr>> {
    if upstreams.is_empty() {
        bail!("no dns upstream configured");
    }
    let mut addresses: Vec<IpAddr> = Vec::new();
    let mut last_error: Option<anyhow::Error> = None;
    let mut had_response = false;
    for qtype in [DNS_TYPE_A, DNS_TYPE_AAAA] {
        let mut id_bytes = [0u8; 2];
        getrandom::fill(&mut id_bytes).context("failed to generate dns query id")?;
        let id = u16::from_be_bytes(id_bytes);
        let payload = build_query(id, host, qtype)?;
        let expects_ipv4 = qtype == DNS_TYPE_A;
        for upstream in upstreams {
            match query_upstream_once(*upstream, payload.clone(), id).await {
                Ok(response) => {
                    had_response = true;
                    for address in loach_common::dns::answer_addresses(&response) {
                        if address.is_ipv4() == expects_ipv4 && !addresses.contains(&address) {
                            addresses.push(address);
                        }
                    }
                    break;
                }
                Err(error) => {
                    debug!(%upstream, host, %error, "上游 DNS 查询失败，尝试下一个");
                    last_error = Some(error);
                }
            }
        }
    }
    if had_response {
        return Ok(addresses
            .into_iter()
            .map(|address| SocketAddr::new(address, port))
            .collect());
    }
    match last_error {
        Some(error) => Err(error).with_context(|| format!("failed to resolve `{host}`")),
        None => Ok(Vec::new()),
    }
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
    response_with_rcode(query, 0)
}

/// 构造「QR=1、RA=1、指定 RCODE、无记录」的应答，保留原始 ID 与问题区。
fn response_with_rcode(query: &DnsQuery, rcode: u8) -> Option<Vec<u8>> {
    let payload = &query.payload;
    let end = question_end(payload)?;
    let query_flags = u16::from_be_bytes([payload[2], payload[3]]);
    let flags = 0x8000 | 0x0080 | (query_flags & 0x0100) | u16::from(rcode & 0x0f);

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
/// 返回「NOERROR、无记录」，避免应用拿到错误的地址族。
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
    /// 配置的直连域名模式。
    pub domains: &'a DomainPatterns,
    /// 直连域名的解析器（本地或经隧道交给服务端）。
    pub resolver: &'a InternalResolver,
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

    // 直连域名按 direct_resolve 决定的来源解析（本地物理网卡或经隧道交给
    // 服务端）。解析失败时返回 SERVFAIL，而不是回退到另一来源，避免把与
    // 配置策略不一致的地址交给应用。
    if direct {
        let resolve_source = direct_access.resolver.source();
        match direct_access
            .resolver
            .query(&query.payload, query.destination)
            .await
        {
            Some(response) => {
                let addresses = loach_common::dns::answer_addresses(&response);
                match build_response(&query, &response) {
                    Some(packet) if packet.len() <= mtu => {
                        tun_tx
                            .send(packet)
                            .context("failed to queue dns response")?;
                        debug!(
                            server = %query.destination,
                            %question,
                            ?addresses,
                            source = resolve_source,
                            "直连域名：解析成功"
                        );
                        return Ok(());
                    }
                    Some(packet) => debug!(
                        server = %query.destination,
                        %question,
                        source = resolve_source,
                        len = packet.len(),
                        mtu,
                        "直连域名的 DNS 应答超过 TUN MTU，已丢弃"
                    ),
                    None => debug!(
                        server = %query.destination,
                        %question,
                        source = resolve_source,
                        "直连域名的 DNS 应答无效，已丢弃"
                    ),
                }
            }
            None => {
                warn!(
                    server = %query.destination,
                    %question,
                    source = resolve_source,
                    "直连域名解析失败；为避免 DNS 污染，不回退到其他解析来源"
                );
                if let Some(packet) = servfail_packet(&query) {
                    if packet.len() <= mtu {
                        tun_tx
                            .send(packet)
                            .context("failed to queue dns servfail response")?;
                    }
                }
            }
        }
        return Ok(());
    }

    // 缓存命中：直接用服务端上一次解析出的地址应答，省去一次隧道往返。
    // 直连域名不查缓存（上面已返回），避免服务端视角/被污染的地址被复用。
    if let Some(cache) = cache {
        if let Some((question_type, question_class)) = question_type_and_class(&query.payload) {
            if question_class == DNS_CLASS_IN && matches!(question_type, DNS_TYPE_A | DNS_TYPE_AAAA)
            {
                if let Some(cached) = cache.lookup(&question, question_type) {
                    if let Some(response) = address_response(&query, &cached.addresses, cached.ttl)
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
            // 只缓存 NOERROR 的 A/AAAA 查询结果；其他响应（如 NXDOMAIN）
            // 仍每次回源，避免把临时故障固化在本地。直连域名在更早的分支
            // 返回，不会进入这里，也不会读写缓存。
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
            match build_response(&query, &response) {
                Some(packet) if packet.len() <= mtu => {
                    tun_tx
                        .send(packet)
                        .context("failed to queue dns response")?;
                    debug!(
                        server = %query.destination,
                        %question,
                        ?answers,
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

/// 构造 SERVFAIL 应答包，用于直连域名本地解析失败时快速失败。
fn servfail_packet(query: &DnsQuery) -> Option<Vec<u8>> {
    let response = response_with_rcode(query, 2)?;
    build_response(query, &response)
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
    fn builds_servfail_for_unresolvable_direct_domains() {
        let query = parse_query(&ipv4_query_packet()).unwrap();
        let packet = servfail_packet(&query).unwrap();
        assert_eq!(
            u16::from_be_bytes([packet[20], packet[21]]),
            query.destination_port,
            "source port is the original DNS server port"
        );
        let response = &packet[28..];
        assert_eq!(&response[0..2], &[0x12, 0x34], "transaction id preserved");
        assert_eq!(response[3] & 0x0f, 2, "RCODE=SERVFAIL");
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0, "ANCOUNT");
        assert!(
            response.len() > DNS_HEADER_LEN,
            "question section should be preserved"
        );
    }

    #[test]
    fn filters_unusable_direct_upstreams() {
        let resolver = LocalResolver::new(vec![
            ("192.168.1.1:53".parse().unwrap(), "wlp2s0".to_owned()),
            ("192.168.1.1:53".parse().unwrap(), "wlp2s0".to_owned()),
            ("127.0.0.53:53".parse().unwrap(), "lo".to_owned()),
            ("8.8.8.8:53".parse().unwrap(), "   ".to_owned()),
            ("0.0.0.0:53".parse().unwrap(), "wlp2s0".to_owned()),
        ]);

        assert_eq!(
            resolver.upstreams,
            vec![DirectUpstream {
                server: "192.168.1.1:53".parse().unwrap(),
                device: "wlp2s0".to_owned(),
            }]
        );
    }

    #[test]
    fn answers_direct_domains_with_local_addresses() {
        let ipv4: IpAddr = "1.2.3.4".parse().unwrap();
        let ipv6: IpAddr = "2001:db8::1".parse().unwrap();

        let response = address_response(&query_with_type(DNS_TYPE_A), &[ipv4, ipv6], 60).unwrap();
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
            address_response(&query_with_type(DNS_TYPE_AAAA), &[ipv4, ipv6], 60).unwrap();
        assert_eq!(
            loach_common::dns::answer_addresses(&response),
            vec![ipv6],
            "AAAA 查询只返回 IPv6 地址"
        );

        // 没有对应地址族时返回 NOERROR、无记录，而不是把查询交给服务端。
        let response = address_response(&query_with_type(DNS_TYPE_A), &[ipv6], 60).unwrap();
        assert!(loach_common::dns::answer_addresses(&response).is_empty());
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0, "ANCOUNT");
        assert_eq!(response[3] & 0x0f, 0, "NOERROR");
    }

    #[test]
    fn ignores_non_address_queries_for_direct_domains() {
        let addresses = [IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))];
        // QTYPE=HTTPS(65)
        assert!(address_response(&query_with_type(65), &addresses, 60).is_none());
    }

    #[test]
    fn builds_valid_direct_response_packet() {
        let query = parse_query(&ipv4_query_packet()).unwrap();
        let response = address_response(&query, &["1.2.3.4".parse().unwrap()], 60).unwrap();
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
    #[test]
    fn validates_tunnel_dns_responses() {
        let response = [0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
        assert!(valid_dns_response(&response, 0x1234));
        assert!(!valid_dns_response(&response, 0x9999), "事务 ID 必须一致");
        let mut query_echo = response;
        query_echo[2] = 0x01;
        assert!(!valid_dns_response(&query_echo, 0x1234), "必须设置 QR 位");
        assert!(!valid_dns_response(&response[..DNS_HEADER_LEN - 1], 0x1234));
    }

    #[tokio::test]
    async fn queries_direct_domain_through_tunnel() {
        use loach_common::{
            crypto::Authenticator,
            mux::{
                MUX_PREFACE_LENGTH, MuxCapabilities, MuxServer, decode_preface,
                encode_server_preface,
            },
        };
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        use tokio_util::{
            codec::Framed,
            compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt},
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let query = dns_payload();
        let expected_query = query.clone();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut preface = [0u8; MUX_PREFACE_LENGTH];
            socket.read_exact(&mut preface).await.unwrap();
            assert_eq!(
                decode_preface(&preface).unwrap(),
                loach_common::protocol::PROTOCOL_VERSION
            );
            socket
                .write_all(&encode_server_preface(MuxCapabilities::none()))
                .await
                .unwrap();
            socket.flush().await.unwrap();

            let mut mux = MuxServer::new(TokioAsyncReadCompatExt::compat(socket), 8);
            // 持续 poll 底层 yamux 连接，否则 stream 上的帧不会被驱动。
            while let Some(stream) = mux.next_stream().await {
                let stream = FuturesAsyncReadCompatExt::compat(stream.unwrap());
                let expected = expected_query.clone();
                tokio::spawn(async move {
                    let mut framed = Framed::new(stream, loach_common::codec::TunnelCodec::new());
                    while let Some(frame) = framed.next().await {
                        match frame.unwrap() {
                            Message::Handshake(handshake) => {
                                assert_eq!(handshake.target, TargetAddr::Dns);
                            }
                            Message::Data(payload) => {
                                assert_eq!(&payload[..], &expected[..]);
                                let mut response = payload.to_vec();
                                response[2] |= 0x80;
                                framed
                                    .send(Message::Data(Bytes::from(response)))
                                    .await
                                    .unwrap();
                            }
                            Message::Close => break,
                        }
                    }
                });
            }
        });

        let pool = MuxPool::new(
            vec![server_addr],
            Authenticator::new("secret").unwrap(),
            crate::mux::MuxOptions::new(1, 8),
            None,
        );
        let resolver = InternalResolver::Tunnel(Arc::new(pool));
        let response = resolver
            .query(&query, "8.8.8.8".parse().unwrap())
            .await
            .unwrap();
        let mut expected = query;
        expected[2] |= 0x80;
        assert_eq!(response, expected);
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn resolves_host_through_configured_upstream() {
        let responder = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = responder.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            for qtype in [DNS_TYPE_A, DNS_TYPE_AAAA] {
                let (read, peer) = responder.recv_from(&mut buffer).await.unwrap();
                let query = &buffer[..read];
                let id = [query[0], query[1]];
                let mut response = Vec::new();
                response.extend_from_slice(&id);
                response.extend_from_slice(&[0x81, 0x80, 0, 1]);
                if qtype == DNS_TYPE_A {
                    response.extend_from_slice(&[0, 1, 0, 0, 0, 0]);
                } else {
                    response.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
                }
                response.extend_from_slice(&query[DNS_HEADER_LEN..]);
                if qtype == DNS_TYPE_A {
                    response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
                    response.extend_from_slice(&[0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
                }
                responder.send_to(&response, peer).await.unwrap();
            }
        });

        let addresses = resolve_with_upstreams("loach.test", 8443, &[upstream])
            .await
            .unwrap();
        assert_eq!(addresses, vec!["1.2.3.4:8443".parse().unwrap()]);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn falls_back_to_next_configured_upstream() {
        let responder = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = responder.local_addr().unwrap();
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();
        // 立即关闭端口，让第一次查询快速收到 connection refused 并回退。
        drop(silent);
        let server = tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            for _ in 0..2 {
                let (read, peer) = responder.recv_from(&mut buffer).await.unwrap();
                let query = &buffer[..read];
                let mut response = vec![query[0], query[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
                response.extend_from_slice(&query[DNS_HEADER_LEN..]);
                responder.send_to(&response, peer).await.unwrap();
            }
        });

        // 第一个上游不可达，第二个返回空应答；整体应成功返回空列表。
        let addresses = resolve_with_upstreams("loach.test", 8443, &[silent_addr, upstream])
            .await
            .unwrap();
        assert!(addresses.is_empty());
        server.await.unwrap();
    }
}
