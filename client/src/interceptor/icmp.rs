//! ICMP Echo 拦截：把本地 `ping` 经隧道交给服务端，由服务端向目标发起真实 ping。
//!
//! 客户端只负责解析 TUN 上的 ICMP Echo Request、封装目标地址并通过隧道
//! 发送；服务端返回的 Echo Reply 再被封装回 IP 包写回 TUN，本地 `ping`
//! 即可看到代理链路的真实可达性与 RTT。由于是应用层转发，TTL 为合成值。

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

use anyhow::{Context, Result};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use loach_common::protocol::{Message, TargetAddr};
use tokio::{sync::mpsc::UnboundedSender, time::timeout};
use tracing::{debug, trace};

use super::packet::ones_complement_sum;
use crate::mux::MuxPool;

/// 等待服务端 ICMP 回复的超时时间。
///
/// 隧道可能经过高延迟/丢包的跨境链路，TCP 重传会放大往返时间；服务端的
/// echo 超时是 connect_timeout（默认 10 秒），这里与 `ping` 默认的等待
/// 时间保持一致，避免过早丢弃仍在途的回复。
const ICMP_REPLY_TIMEOUT: Duration = Duration::from_secs(10);
/// ICMP 头长度。
const ICMP_HEADER_LEN: usize = 8;

/// 从 TUN 收到的 IP 包中解析出的 ICMP Echo Request。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcmpEchoRequest {
    /// 发起 ping 的本地地址（TUN 地址）。
    pub source: IpAddr,
    /// 被探测的远程地址。
    pub destination: IpAddr,
    /// 完整 ICMP 报文（含 8 字节头）。
    pub payload: Bytes,
    /// 是否为 IPv4 报文。
    pub ipv4: bool,
}

/// 解析 IPv4/IPv6 的 ICMP Echo Request；其他包返回 `None`。
pub fn parse_echo_request(packet: &[u8]) -> Option<IcmpEchoRequest> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => parse_ipv4(packet),
        Some(6) => parse_ipv6(packet),
        _ => None,
    }
}

fn parse_ipv4(packet: &[u8]) -> Option<IcmpEchoRequest> {
    if packet.len() < 20 {
        return None;
    }
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    if header_len < 20 || packet.len() < header_len + ICMP_HEADER_LEN {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len < header_len + ICMP_HEADER_LEN || total_len > packet.len() {
        return None;
    }
    if packet[9] != 1 {
        return None;
    }
    // 只处理未分片的报文：MF 位与分片偏移都必须为 0。
    if u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0 {
        return None;
    }

    let icmp = &packet[header_len..total_len];
    if icmp[0] != 8 {
        return None;
    }

    Some(IcmpEchoRequest {
        source: IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?)),
        destination: IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?)),
        payload: Bytes::copy_from_slice(icmp),
        ipv4: true,
    })
}

fn parse_ipv6(packet: &[u8]) -> Option<IcmpEchoRequest> {
    if packet.len() < 40 + ICMP_HEADER_LEN {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if payload_len < ICMP_HEADER_LEN || packet.len() < 40 + payload_len {
        return None;
    }
    // 暂时不处理带扩展头的 IPv6 报文。
    if packet[6] != 58 {
        return None;
    }

    let icmp = &packet[40..40 + payload_len];
    if icmp[0] != 128 {
        return None;
    }

    Some(IcmpEchoRequest {
        source: IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?)),
        destination: IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?)),
        payload: Bytes::copy_from_slice(icmp),
        ipv4: false,
    })
}

/// 把服务端返回的 ICMP Echo Reply 封装成写回 TUN 的 IP 包。
pub fn build_echo_reply(request: &IcmpEchoRequest, reply: &[u8]) -> Option<Vec<u8>> {
    if reply.len() < ICMP_HEADER_LEN {
        return None;
    }
    let expected_type = if request.ipv4 { 0 } else { 129 };
    if reply[0] != expected_type {
        return None;
    }

    let mut icmp = reply.to_vec();
    // 内核会改写 ICMP datagram socket 的 identifier，回填客户端原始值，
    // 本地 ping 才会把这个回复认作自己请求的结果。
    icmp[4..6].copy_from_slice(&request.payload[4..6]);

    match (request.ipv4, request.source, request.destination) {
        (true, IpAddr::V4(source), IpAddr::V4(destination)) => {
            icmp[2..4].fill(0);
            let checksum = ones_complement_sum(&icmp);
            icmp[2..4].copy_from_slice(&checksum.to_be_bytes());
            Some(wrap_ipv4(destination, source, &icmp))
        }
        (false, IpAddr::V6(source), IpAddr::V6(destination)) => {
            icmp[2..4].fill(0);
            let checksum = icmpv6_checksum(destination, source, &icmp);
            icmp[2..4].copy_from_slice(&checksum.to_be_bytes());
            Some(wrap_ipv6(destination, source, &icmp))
        }
        _ => None,
    }
}

/// 拦截一个 ICMP Echo 请求：打开 mux stream、转发请求并把回复写回 TUN。
pub async fn forward(
    request: IcmpEchoRequest,
    pool: &MuxPool,
    tun_tx: &UnboundedSender<Vec<u8>>,
) -> Result<()> {
    let target = TargetAddr::Icmp(request.destination);
    debug!(%target, "拦截到 ICMP Echo 请求，打开 mux stream");
    let tunnel = pool
        .connect(target.clone())
        .await
        .context("failed to connect server for icmp")?;
    let mut framed = tunnel.into_inner();

    framed
        .send(Message::Data(request.payload.clone()))
        .await
        .context("failed to send icmp request")?;

    match timeout(ICMP_REPLY_TIMEOUT, framed.next()).await {
        Ok(Some(Ok(Message::Data(reply)))) => match build_echo_reply(&request, &reply) {
            Some(packet) => {
                tun_tx.send(packet).context("failed to queue icmp reply")?;
                trace!(%target, "已向 TUN 写入 ICMP Echo Reply");
            }
            None => debug!(%target, "服务端返回的 ICMP 回复无效"),
        },
        Ok(Some(Ok(Message::Close))) | Ok(None) => {
            debug!(%target, "服务端未返回 ICMP 回复（目标不可达）");
        }
        Ok(Some(Ok(other))) => debug!(%target, ?other, "收到意外的 ICMP 隧道帧"),
        Ok(Some(Err(error))) => return Err(error).context("failed to decode icmp reply"),
        Err(_) => debug!(%target, "等待 ICMP 回复超时"),
    }

    Ok(())
}

/// 构造 IPv4 回复包：源/目的地址互换，TTL 使用合成值。
fn wrap_ipv4(source: Ipv4Addr, destination: Ipv4Addr, icmp: &[u8]) -> Vec<u8> {
    let total_len = 20 + icmp.len();
    let mut packet = vec![0u8; total_len];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 1;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());

    let checksum = ones_complement_sum(&packet[..20]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet[20..].copy_from_slice(icmp);
    packet
}

/// 构造 IPv6 回复包：源/目的地址互换，Hop Limit 使用合成值。
fn wrap_ipv6(source: Ipv6Addr, destination: Ipv6Addr, icmp: &[u8]) -> Vec<u8> {
    let mut packet = vec![0u8; 40 + icmp.len()];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(icmp.len() as u16).to_be_bytes());
    packet[6] = 58;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());
    packet[40..].copy_from_slice(icmp);
    packet
}

/// 计算 ICMPv6 校验和（包含 IPv6 伪首部）。
fn icmpv6_checksum(source: Ipv6Addr, destination: Ipv6Addr, icmp: &[u8]) -> u16 {
    let mut data = Vec::with_capacity(40 + icmp.len());
    data.extend_from_slice(&source.octets());
    data.extend_from_slice(&destination.octets());
    data.extend_from_slice(&(icmp.len() as u32).to_be_bytes());
    data.extend_from_slice(&[0, 0, 0, 58]);
    data.extend_from_slice(icmp);
    ones_complement_sum(&data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn icmp_echo_request(ipv6: bool) -> Vec<u8> {
        let request_type = if ipv6 { 128 } else { 8 };
        let mut icmp = vec![request_type, 0, 0, 0, 0x12, 0x34, 0x00, 0x01];
        icmp.extend_from_slice(b"loach-ping");
        icmp
    }

    fn ipv4_echo_packet() -> Vec<u8> {
        let icmp = icmp_echo_request(false);
        let total_len = 20 + icmp.len();
        let mut packet = vec![0u8; total_len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 1;
        packet[12..16].copy_from_slice(&[10, 88, 0, 1]);
        packet[16..20].copy_from_slice(&[8, 8, 8, 8]);
        packet[20..].copy_from_slice(&icmp);
        packet
    }

    fn ipv6_echo_packet() -> Vec<u8> {
        let icmp = icmp_echo_request(true);
        let mut packet = vec![0u8; 40 + icmp.len()];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(icmp.len() as u16).to_be_bytes());
        packet[6] = 58;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&"fd00::1".parse::<Ipv6Addr>().unwrap().octets());
        packet[24..40].copy_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        packet[40..].copy_from_slice(&icmp);
        packet
    }

    #[test]
    fn parses_ipv4_echo_request() {
        let request = parse_echo_request(&ipv4_echo_packet()).unwrap();
        assert_eq!(request.source, "10.88.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(request.destination, "8.8.8.8".parse::<IpAddr>().unwrap());
        assert!(request.ipv4);
        assert_eq!(&request.payload[8..], b"loach-ping");
    }

    #[test]
    fn parses_ipv6_echo_request() {
        let request = parse_echo_request(&ipv6_echo_packet()).unwrap();
        assert_eq!(request.source, "fd00::1".parse::<IpAddr>().unwrap());
        assert_eq!(
            request.destination,
            "2001:db8::1".parse::<IpAddr>().unwrap()
        );
        assert!(!request.ipv4);
    }

    #[test]
    fn ignores_non_echo_packets() {
        let mut tcp = ipv4_echo_packet();
        tcp[9] = 6;
        assert!(parse_echo_request(&tcp).is_none());

        let mut reply = ipv4_echo_packet();
        reply[20] = 0;
        assert!(parse_echo_request(&reply).is_none());

        // MF 位置位的首片不是完整报文，不能当成 Echo Request 处理。
        let mut fragmented = ipv4_echo_packet();
        fragmented[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        assert!(parse_echo_request(&fragmented).is_none());

        // 分片偏移非 0。
        let mut offset = ipv4_echo_packet();
        offset[6..8].copy_from_slice(&1u16.to_be_bytes());
        assert!(parse_echo_request(&offset).is_none());

        assert!(parse_echo_request(&[]).is_none());
        assert!(parse_echo_request(&[0x45]).is_none());
    }

    #[test]
    fn builds_valid_ipv4_echo_reply() {
        let request = parse_echo_request(&ipv4_echo_packet()).unwrap();
        let mut reply = vec![0, 0, 0, 0, 0xaa, 0xbb, 0x00, 0x01];
        reply.extend_from_slice(b"loach-ping");

        let packet = build_echo_reply(&request, &reply).unwrap();
        assert_eq!(packet[9], 1, "protocol should be ICMP");
        assert_eq!(packet[8], 64, "TTL should be synthesized");
        assert_eq!(
            &packet[12..16],
            &[8, 8, 8, 8],
            "source should be the target"
        );
        assert_eq!(
            &packet[16..20],
            &[10, 88, 0, 1],
            "destination should be local"
        );
        assert_eq!(packet[20], 0, "ICMP type should be Echo Reply");
        assert_eq!(
            &packet[24..26],
            &[0x12, 0x34],
            "identifier should be restored"
        );
        assert_eq!(
            ones_complement_sum(&packet[..20]),
            0,
            "IPv4 header checksum"
        );
        assert_eq!(
            ones_complement_sum(&packet[20..]),
            0,
            "ICMP checksum should be valid"
        );
    }

    #[test]
    fn builds_valid_ipv6_echo_reply() {
        let request = parse_echo_request(&ipv6_echo_packet()).unwrap();
        let mut reply = vec![129, 0, 0, 0, 0xaa, 0xbb, 0x00, 0x01];
        reply.extend_from_slice(b"loach-ping");

        let packet = build_echo_reply(&request, &reply).unwrap();
        assert_eq!(packet[6], 58, "next header should be ICMPv6");
        assert_eq!(packet[7], 64, "hop limit should be synthesized");
        assert_eq!(
            &packet[8..24],
            &"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets()
        );
        assert_eq!(
            &packet[24..40],
            &"fd00::1".parse::<Ipv6Addr>().unwrap().octets()
        );
        assert_eq!(packet[40], 129);
        assert_eq!(
            icmpv6_checksum(
                "2001:db8::1".parse().unwrap(),
                "fd00::1".parse().unwrap(),
                &packet[40..]
            ),
            0,
            "ICMPv6 checksum should be valid"
        );
    }

    #[test]
    fn rejects_invalid_server_replies() {
        let request = parse_echo_request(&ipv4_echo_packet()).unwrap();
        assert!(build_echo_reply(&request, &[0, 0, 0]).is_none());
        // Echo Request 类型不能当作回复
        let mut wrong_type = vec![8, 0, 0, 0, 0, 0, 0, 1];
        wrong_type.extend_from_slice(b"loach-ping");
        assert!(build_echo_reply(&request, &wrong_type).is_none());
    }
}
