//! DNS 查询拦截：把本地 DNS 查询经隧道交给服务端解析。
//!
//! 当 `[dns] mode = "server"` 时，客户端把发往 DNS 服务器的 UDP 查询
//! 原样转发给服务端，由服务端使用自己的上游 DNS 解析，再把响应封装回
//! UDP/IP 包写回 TUN。这样应用拿到的地址与「服务端视角」保持一致。

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use anyhow::{Context, Result};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use loach_common::{
    crypto::Authenticator,
    protocol::{Message, TargetAddr},
};
use tokio::{sync::mpsc::UnboundedSender, time::timeout};
use tracing::debug;

use super::packet::ones_complement_sum;
use crate::tunnel::Tunnel;

/// 等待服务端 DNS 响应的超时时间。
const DNS_REPLY_TIMEOUT: Duration = Duration::from_secs(5);
const DNS_PORT: u16 = 53;
const DNS_HEADER_LEN: usize = 12;
const UDP_HEADER_LEN: usize = 8;
const UDP_PROTOCOL: u8 = 17;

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

/// AAAA 记录的 QTYPE。
const DNS_TYPE_AAAA: u16 = 28;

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
    let end = question_end(payload)?;
    Some(u16::from_be_bytes([payload[end - 4], payload[end - 3]]))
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

/// 拦截一个 DNS 查询：建立隧道、转发查询并把响应写回 TUN。
pub async fn forward(
    query: DnsQuery,
    server_addrs: &[SocketAddr],
    authenticator: &Authenticator,
    tun_tx: &UnboundedSender<Vec<u8>>,
    mtu: usize,
    filter_aaaa: bool,
) -> Result<()> {
    let question = loach_common::dns::question_name(&query.payload)
        .unwrap_or_else(|| "<invalid dns query>".to_owned());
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

    debug!(
        server = %query.destination,
        port = query.destination_port,
        %question,
        "拦截到 DNS 查询，交给服务端解析"
    );
    let tunnel = Tunnel::connect(server_addrs, TargetAddr::Dns, authenticator)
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
