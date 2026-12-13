//! 通用 UDP 数据报拦截与转发。
//!
//! TUN 上的每个 UDP 数据报按「源地址、源端口、目标地址、目标端口」归入
//! 一条会话；每条会话在 mux 连接上打开一条 stream，隧道里的 `Data` 帧就是
//! 一个完整的数据报。服务端把数据报原样发给目标，再把目标返回的数据报
//! 发回客户端，由客户端重新封装成 IP/UDP 包写回 TUN。
//!
//! 当前只处理未分片的 IPv4 报文与不带扩展头的 IPv6 报文；其他 UDP 报文
//! 会被丢弃并输出 debug 日志。

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use loach_common::{
    codec::CodecError,
    protocol::{Message, TargetAddr},
};
use tokio::{
    sync::mpsc::{self, UnboundedSender},
    time::timeout,
};
use tracing::{debug, trace};

use super::packet::ones_complement_sum;
use crate::mux::MuxPool;

const UDP_HEADER_LEN: usize = 8;
const UDP_PROTOCOL: u8 = 17;
/// UDP 会话空闲多久后关闭。
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// 会话结束时尽力发送 Close 的超时时间，避免隧道背压时任务无法退出。
const CLOSE_SEND_TIMEOUT: Duration = Duration::from_secs(5);
/// 每条会话最多缓存多少个待发送数据报；超出时丢弃新数据报。
const UDP_QUEUE_DEPTH: usize = 64;

/// UDP 会话的五元组（不含协议号，固定为 UDP）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct UdpFlowKey {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
}

/// 从 TUN 收到的 UDP 数据报。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UdpDatagram {
    pub flow: UdpFlowKey,
    pub payload: Bytes,
    pub ipv4: bool,
}

/// 解析 IPv4/IPv6 的 UDP 数据报；其他报文返回 `None`。
pub(crate) fn parse(packet: &[u8]) -> Option<UdpDatagram> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => parse_ipv4(packet),
        Some(6) => parse_ipv6(packet),
        _ => None,
    }
}

fn parse_ipv4(packet: &[u8]) -> Option<UdpDatagram> {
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
    // 目前不支持 IP 分片：MF 位或分片偏移非 0 时跳过。
    if u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0 {
        return None;
    }

    let (source_port, destination_port, payload) = parse_udp(&packet[header_len..total_len])?;
    Some(UdpDatagram {
        flow: UdpFlowKey {
            source: IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?)),
            destination: IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?)),
            source_port,
            destination_port,
        },
        payload: Bytes::copy_from_slice(payload),
        ipv4: true,
    })
}

fn parse_ipv6(packet: &[u8]) -> Option<UdpDatagram> {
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
    Some(UdpDatagram {
        flow: UdpFlowKey {
            source: IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?)),
            destination: IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?)),
            source_port,
            destination_port,
        },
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
    Some((source_port, destination_port, &udp[UDP_HEADER_LEN..udp_len]))
}

/// 把服务端返回的 UDP 负载封装成写回 TUN 的 IP/UDP 包。
///
/// 源/目的地址与端口互换；`payload` 允许为空（合法的 0 长度数据报）。
pub(crate) fn build_response(datagram: &UdpDatagram, payload: &[u8]) -> Option<Vec<u8>> {
    // IPv4 的总长度包含 20 字节 IP 头；IPv6 的负载长度只包含 UDP 部分。
    let max_udp_len = if datagram.ipv4 {
        usize::from(u16::MAX) - 20
    } else {
        usize::from(u16::MAX)
    };
    if UDP_HEADER_LEN + payload.len() > max_udp_len {
        return None;
    }

    match (
        datagram.ipv4,
        datagram.flow.source,
        datagram.flow.destination,
    ) {
        (true, IpAddr::V4(source), IpAddr::V4(destination)) => Some(wrap_ipv4(
            destination,
            source,
            datagram.flow.destination_port,
            datagram.flow.source_port,
            payload,
        )),
        (false, IpAddr::V6(source), IpAddr::V6(destination)) => Some(wrap_ipv6(
            destination,
            source,
            datagram.flow.destination_port,
            datagram.flow.source_port,
            payload,
        )),
        _ => None,
    }
}

fn wrap_ipv4(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = UDP_HEADER_LEN + payload.len();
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

    write_udp(source_port, destination_port, payload, &mut packet[20..]);
    let checksum = udp_checksum_v4(source, destination, &packet[20..]);
    packet[26..28].copy_from_slice(&checksum.to_be_bytes());
    packet
}

fn wrap_ipv6(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = UDP_HEADER_LEN + payload.len();
    let mut packet = vec![0u8; 40 + udp_len];

    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    packet[6] = UDP_PROTOCOL;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());

    write_udp(source_port, destination_port, payload, &mut packet[40..]);
    let checksum = udp_checksum_v6(source, destination, &packet[40..]);
    packet[46..48].copy_from_slice(&checksum.to_be_bytes());
    packet
}

fn write_udp(source_port: u16, destination_port: u16, payload: &[u8], udp: &mut [u8]) {
    let udp_len = udp.len() as u16;
    udp[0..2].copy_from_slice(&source_port.to_be_bytes());
    udp[2..4].copy_from_slice(&destination_port.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    udp[6..8].fill(0);
    udp[UDP_HEADER_LEN..].copy_from_slice(payload);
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

/// 每条 UDP 会话共享的转发工具。
#[derive(Clone)]
pub(crate) struct UdpForwarder {
    pool: Arc<MuxPool>,
    tun_tx: UnboundedSender<Vec<u8>>,
    mtu: usize,
}

impl UdpForwarder {
    pub(crate) fn new(pool: Arc<MuxPool>, tun_tx: UnboundedSender<Vec<u8>>, mtu: usize) -> Self {
        Self { pool, tun_tx, mtu }
    }
}

/// UDP 会话表。
#[derive(Clone, Default)]
pub(crate) struct UdpFlows {
    inner: Arc<Mutex<HashMap<UdpFlowKey, FlowEntry>>>,
    next_id: Arc<AtomicU64>,
}

impl UdpFlows {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// 把 TUN 上的数据报投递给已有会话，或为新的五元组创建会话。
    pub(crate) fn dispatch(&self, datagram: UdpDatagram, forwarder: &UdpForwarder) {
        let key = datagram.flow;
        trace!(
            source = %key.source,
            source_port = key.source_port,
            destination = %key.destination,
            destination_port = key.destination_port,
            len = datagram.payload.len(),
            "拦截到 UDP 数据报"
        );

        let mut flows = self.inner.lock().expect("udp flow map poisoned");
        if let Some(entry) = flows.get(&key) {
            match entry.sender.try_send(datagram.payload.clone()) {
                Ok(()) => return,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    debug!(
                        source = %key.source,
                        destination = %key.destination,
                        "UDP 发送队列已满，丢弃数据报"
                    );
                    return;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    flows.remove(&key);
                }
            }
        }

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (sender, receiver) = mpsc::channel(UDP_QUEUE_DEPTH);
        if sender.try_send(datagram.payload.clone()).is_err() {
            return;
        }
        debug!(
            source = %key.source,
            source_port = key.source_port,
            destination = %key.destination,
            destination_port = key.destination_port,
            "新建 UDP 会话"
        );
        flows.insert(key, FlowEntry { id, sender });
        drop(flows);

        let flows = self.clone();
        let forwarder = forwarder.clone();
        tokio::spawn(run_flow(flows, id, receiver, datagram, forwarder));
    }

    fn remove(&self, key: UdpFlowKey, id: u64) {
        let mut flows = self.inner.lock().expect("udp flow map poisoned");
        if flows.get(&key).is_some_and(|entry| entry.id == id) {
            flows.remove(&key);
        }
    }
}

struct FlowEntry {
    id: u64,
    sender: mpsc::Sender<Bytes>,
}

enum FlowEvent {
    Outbound(Option<Bytes>),
    Inbound(Option<Result<Message, CodecError>>),
}

async fn run_flow(
    flows: UdpFlows,
    id: u64,
    mut receiver: mpsc::Receiver<Bytes>,
    datagram: UdpDatagram,
    forwarder: UdpForwarder,
) {
    let key = datagram.flow;
    let target = TargetAddr::Udp(SocketAddr::new(key.destination, key.destination_port));

    let tunnel = match forwarder.pool.connect(target).await {
        Ok(tunnel) => tunnel,
        Err(error) => {
            let error = loach_common::error::format_chain(error.chain());
            debug!(
                source = %key.source,
                destination = %key.destination,
                %error,
                "建立 UDP 会话失败"
            );
            flows.remove(key, id);
            return;
        }
    };

    let (mut sink, mut stream) = tunnel.into_inner().split();
    loop {
        let event = timeout(UDP_IDLE_TIMEOUT, async {
            tokio::select! {
                outbound = receiver.recv() => FlowEvent::Outbound(outbound),
                frame = stream.next() => FlowEvent::Inbound(frame),
            }
        })
        .await;

        match event {
            Err(_) => {
                debug!(
                    source = %key.source,
                    destination = %key.destination,
                    "UDP 会话空闲超时"
                );
                break;
            }
            Ok(FlowEvent::Outbound(None)) => break,
            Ok(FlowEvent::Outbound(Some(payload))) => {
                trace!(
                    source = %key.source,
                    destination = %key.destination,
                    len = payload.len(),
                    "TUN -> 隧道 UDP 数据报"
                );
                if let Err(error) = sink.send(Message::Data(payload)).await {
                    debug!(%error, "发送 UDP 数据报到隧道失败");
                    break;
                }
            }
            Ok(FlowEvent::Inbound(Some(Ok(Message::Data(payload))))) => {
                trace!(
                    source = %key.destination,
                    destination = %key.source,
                    len = payload.len(),
                    "隧道 -> TUN UDP 数据报"
                );
                match build_response(&datagram, &payload) {
                    Some(packet) if packet.len() <= forwarder.mtu => {
                        if forwarder.tun_tx.send(packet).is_err() {
                            break;
                        }
                    }
                    Some(packet) => debug!(
                        len = packet.len(),
                        mtu = forwarder.mtu,
                        "UDP 响应超过 TUN MTU，已丢弃"
                    ),
                    None => debug!("服务端返回的 UDP 响应无法封装"),
                }
            }
            Ok(FlowEvent::Inbound(Some(Ok(Message::Close)))) => {
                debug!(
                    source = %key.source,
                    destination = %key.destination,
                    "服务端关闭 UDP 会话"
                );
                break;
            }
            Ok(FlowEvent::Inbound(Some(Ok(Message::Handshake(_))))) => {
                debug!("收到意外的握手帧，关闭 UDP 会话");
                break;
            }
            Ok(FlowEvent::Inbound(Some(Err(error)))) => {
                debug!(%error, "UDP stream 解码失败");
                break;
            }
            Ok(FlowEvent::Inbound(None)) => break,
        }
    }

    let _ = timeout(CLOSE_SEND_TIMEOUT, sink.send(Message::Close)).await;
    flows.remove(key, id);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn udp_payload() -> &'static [u8] {
        b"datagram"
    }

    fn ipv4_packet(protocol: u8, fragment: u16) -> Vec<u8> {
        let payload = udp_payload();
        let udp_len = UDP_HEADER_LEN + payload.len();
        let total_len = 20 + udp_len;
        let mut packet = vec![0u8; total_len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        packet[6..8].copy_from_slice(&fragment.to_be_bytes());
        packet[8] = 64;
        packet[9] = protocol;
        packet[12..16].copy_from_slice(&[10, 88, 0, 1]);
        packet[16..20].copy_from_slice(&[1, 1, 1, 1]);
        packet[20..22].copy_from_slice(&40000u16.to_be_bytes());
        packet[22..24].copy_from_slice(&443u16.to_be_bytes());
        packet[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
        packet[28..].copy_from_slice(payload);
        packet
    }

    fn ipv6_packet() -> Vec<u8> {
        let payload = udp_payload();
        let udp_len = UDP_HEADER_LEN + payload.len();
        let mut packet = vec![0u8; 40 + udp_len];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        packet[6] = UDP_PROTOCOL;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&"fd00::1".parse::<Ipv6Addr>().unwrap().octets());
        packet[24..40].copy_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        packet[40..42].copy_from_slice(&40000u16.to_be_bytes());
        packet[42..44].copy_from_slice(&443u16.to_be_bytes());
        packet[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
        packet[48..].copy_from_slice(payload);
        packet
    }

    #[test]
    fn parses_ipv4_udp_datagram() {
        let datagram = parse(&ipv4_packet(UDP_PROTOCOL, 0)).unwrap();
        assert_eq!(datagram.flow.source, "10.88.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(
            datagram.flow.destination,
            "1.1.1.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(datagram.flow.source_port, 40000);
        assert_eq!(datagram.flow.destination_port, 443);
        assert!(datagram.ipv4);
        assert_eq!(&datagram.payload[..], udp_payload());
    }

    #[test]
    fn parses_ipv6_udp_datagram() {
        let datagram = parse(&ipv6_packet()).unwrap();
        assert_eq!(datagram.flow.source, "fd00::1".parse::<IpAddr>().unwrap());
        assert_eq!(
            datagram.flow.destination,
            "2001:db8::1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(datagram.flow.source_port, 40000);
        assert_eq!(datagram.flow.destination_port, 443);
        assert!(!datagram.ipv4);
    }

    #[test]
    fn ignores_non_udp_and_fragmented_packets() {
        assert!(parse(&ipv4_packet(6, 0)).is_none());
        // MF 位被置位：属于分片。
        assert!(parse(&ipv4_packet(UDP_PROTOCOL, 0x2000)).is_none());
        // 分片偏移非 0。
        assert!(parse(&ipv4_packet(UDP_PROTOCOL, 1)).is_none());
        assert!(parse(&[]).is_none());
        assert!(parse(&[0x45]).is_none());
    }

    #[test]
    fn builds_valid_ipv4_response() {
        let datagram = parse(&ipv4_packet(UDP_PROTOCOL, 0)).unwrap();
        let packet = build_response(&datagram, b"reply").unwrap();

        assert_eq!(packet[9], UDP_PROTOCOL);
        assert_eq!(packet[8], 64);
        assert_eq!(&packet[12..16], &[1, 1, 1, 1]);
        assert_eq!(&packet[16..20], &[10, 88, 0, 1]);
        assert_eq!(u16::from_be_bytes([packet[20], packet[21]]), 443);
        assert_eq!(u16::from_be_bytes([packet[22], packet[23]]), 40000);
        assert_eq!(&packet[28..], b"reply");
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
        let datagram = parse(&ipv6_packet()).unwrap();
        let packet = build_response(&datagram, b"reply").unwrap();

        assert_eq!(packet[6], UDP_PROTOCOL);
        assert_eq!(packet[7], 64);
        assert_eq!(
            &packet[8..24],
            &"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets()
        );
        assert_eq!(
            &packet[24..40],
            &"fd00::1".parse::<Ipv6Addr>().unwrap().octets()
        );
        assert_eq!(u16::from_be_bytes([packet[40], packet[41]]), 443);
        assert_eq!(u16::from_be_bytes([packet[42], packet[43]]), 40000);
        assert_eq!(&packet[48..], b"reply");

        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&packet[8..40]);
        pseudo.extend_from_slice(&[0, 0]);
        pseudo.extend_from_slice(&packet[44..46]);
        pseudo.extend_from_slice(&[0, 0, 0, UDP_PROTOCOL]);
        pseudo.extend_from_slice(&packet[40..]);
        assert_eq!(ones_complement_sum(&pseudo), 0, "UDP checksum");
    }

    #[test]
    fn builds_empty_udp_response() {
        let datagram = parse(&ipv4_packet(UDP_PROTOCOL, 0)).unwrap();
        let packet = build_response(&datagram, &[]).unwrap();
        assert_eq!(packet.len(), 20 + UDP_HEADER_LEN);
        assert_eq!(u16::from_be_bytes([packet[24], packet[25]]), 8);
    }

    #[test]
    fn rejects_response_larger_than_ipv4_maximum() {
        let datagram = parse(&ipv4_packet(UDP_PROTOCOL, 0)).unwrap();
        let payload = vec![0u8; usize::from(u16::MAX) - 20 - UDP_HEADER_LEN + 1];
        assert!(build_response(&datagram, &payload).is_none());
    }

    #[tokio::test]
    async fn forwards_datagrams_through_mux_and_writes_reply_to_tun() {
        use loach_common::{
            codec::TunnelCodec,
            mux::{
                MUX_PREFACE_LENGTH, MuxCapabilities, MuxServer, decode_preface,
                encode_server_preface,
            },
            protocol::PROTOCOL_VERSION,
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
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut preface = [0u8; MUX_PREFACE_LENGTH];
            socket.read_exact(&mut preface).await.unwrap();
            assert_eq!(decode_preface(&preface).unwrap(), PROTOCOL_VERSION);
            socket
                .write_all(&encode_server_preface(MuxCapabilities::none().with_ipv6()))
                .await
                .unwrap();
            socket.flush().await.unwrap();

            let mut mux = MuxServer::new(TokioAsyncReadCompatExt::compat(socket), 8);
            while let Some(stream) = mux.next_stream().await {
                let stream = FuturesAsyncReadCompatExt::compat(stream.unwrap());
                tokio::spawn(async move {
                    let mut framed = Framed::new(stream, TunnelCodec::new());
                    while let Some(frame) = framed.next().await {
                        match frame.unwrap() {
                            Message::Handshake(handshake) => {
                                assert!(matches!(handshake.target, TargetAddr::Udp(_)));
                            }
                            Message::Data(payload) => {
                                let mut reply = b"reply:".to_vec();
                                reply.extend_from_slice(&payload);
                                framed
                                    .send(Message::Data(Bytes::from(reply)))
                                    .await
                                    .unwrap();
                            }
                            Message::Close => {
                                framed.send(Message::Close).await.unwrap();
                                break;
                            }
                        }
                    }
                });
            }
        });

        let pool = Arc::new(MuxPool::new(
            vec![server_addr],
            loach_common::crypto::Authenticator::new("secret").unwrap(),
            crate::mux::MuxOptions::new(1, 8),
            None,
        ));
        let (tun_tx, mut tun_rx) = tokio::sync::mpsc::unbounded_channel();
        let forwarder = UdpForwarder::new(pool, tun_tx, 1500);
        let flows = UdpFlows::new();
        let datagram = parse(&ipv4_packet(UDP_PROTOCOL, 0)).unwrap();
        flows.dispatch(datagram, &forwarder);

        let packet = timeout(Duration::from_secs(2), tun_rx.recv())
            .await
            .expect("timed out waiting for udp reply")
            .expect("tun channel closed");
        let reply = parse(&packet).unwrap();
        assert_eq!(&reply.payload[..], b"reply:datagram");
        assert_eq!(reply.flow.source, "1.1.1.1".parse::<IpAddr>().unwrap());
        assert_eq!(
            reply.flow.destination,
            "10.88.0.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(reply.flow.source_port, 443);
        assert_eq!(reply.flow.destination_port, 40000);

        server.abort();
    }

    #[tokio::test]
    async fn removes_flow_when_connection_fails() {
        let flows = UdpFlows::new();
        // 空地址列表让拨号立即失败，避免依赖平台的连接拒绝行为。
        let pool = Arc::new(MuxPool::new(
            Vec::new(),
            loach_common::crypto::Authenticator::new("secret").unwrap(),
            crate::mux::MuxOptions::new(1, 1),
            None,
        ));
        let (tun_tx, _tun_rx) = tokio::sync::mpsc::unbounded_channel();
        let forwarder = UdpForwarder::new(pool, tun_tx, 1500);
        let datagram = parse(&ipv4_packet(UDP_PROTOCOL, 0)).unwrap();

        flows.dispatch(datagram, &forwarder);
        assert_eq!(flows.inner.lock().unwrap().len(), 1);

        timeout(Duration::from_secs(2), async {
            loop {
                if flows.inner.lock().unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("failed flow should be removed");
    }
}
