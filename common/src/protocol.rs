//! 隧道协议帧定义。
//!
//! 每一帧以 1 字节的消息类型开始，外层由 [`crate::codec::TunnelCodec`]
//! 使用 4 字节大端长度前缀分帧。
//!
//! 握手帧布局：
//!
//! ```text
//! | 0x01 | version:u8 | timestamp:u64 | nonce:[u8;16] | addr_type:u8 | addr | port:u16 | token_len:u8 | token |
//! ```
//!
//! `timestamp`、`nonce` 与目标地址一起参与 token 的 HMAC 签名；服务端用
//! 时间窗与 nonce 重放缓存拒绝过期或重复的握手。
//!
//! 数据帧布局：
//!
//! ```text
//! | 0x02 | payload... |
//! ```
//!
//! 关闭帧用于表示发送方不会再发送数据（半关闭），布局：
//!
//! ```text
//! | 0x03 |
//! ```

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    str::FromStr,
};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use thiserror::Error;

/// 当前协议版本。
///
/// 版本 2 起，客户端与服务端之间使用 yamux 多路复用，握手帧运行在单条
/// 逻辑 stream 内；版本 3 起，服务端在 mux 前言阶段返回自身能力（例如是否
/// 具备 IPv6 出口），客户端据此决定是否代理 IPv6；版本 4 起，握手帧携带
/// 时间戳与 nonce 并纳入 token 签名，服务端据此拒绝过期与重放的握手。
/// 旧版本连接会在前言阶段被拒绝。
pub const PROTOCOL_VERSION: u8 = 4;

/// 单帧最大长度（外层长度前缀允许的最大值）。
pub const MAX_FRAME_LENGTH: usize = 16 * 1024 * 1024;

/// 握手帧的最大长度。
///
/// 正常握手帧最长约 541 字节（消息类型、版本、时间戳、nonce、域名、端口
/// 与 token 各占少量字节）。服务端读取首帧时使用这个更小的上限：非隧道流量（端口
/// 扫描、HTTP/TLS 误连）的前 4 个字节往往会被解析成几十亿字节的长度，
/// 提前拒绝既能给出更明确的日志，也避免按 [`MAX_FRAME_LENGTH`] 预留内存。
pub const MAX_HANDSHAKE_FRAME_LENGTH: usize = 4 * 1024;

/// token 最大长度，受 `token_len:u8` 限制。
pub const MAX_TOKEN_LENGTH: usize = u8::MAX as usize;

/// 域名最大长度，受 `domain_len:u8` 限制。
pub const MAX_DOMAIN_LENGTH: usize = u8::MAX as usize;

/// 握手 nonce 的长度。
pub const NONCE_LENGTH: usize = 16;

/// 握手随机数。每次握手都必须重新生成，供服务端识别重放。
pub type Nonce = [u8; NONCE_LENGTH];

/// 握手签名原文的域分离前缀。
///
/// 前缀与协议版本绑定：将来即使在同一密钥下增加其他签名用途，也不会与
/// 握手签名混淆。
const HANDSHAKE_SIGNING_PREFIX: &[u8] = b"loach-handshake-v4";

const TAG_HANDSHAKE: u8 = 0x01;
const TAG_DATA: u8 = 0x02;
const TAG_CLOSE: u8 = 0x03;

const ADDR_IPV4: u8 = 0x01;
const ADDR_IPV6: u8 = 0x02;
const ADDR_DOMAIN: u8 = 0x03;
const ADDR_ICMPV4: u8 = 0x04;
const ADDR_ICMPV6: u8 = 0x05;
const ADDR_DNS: u8 = 0x06;
const ADDR_UDPV4: u8 = 0x07;
const ADDR_UDPV6: u8 = 0x08;
const ADDR_MONITOR: u8 = 0x09;

/// 代理目标地址。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    /// IPv4 地址与端口。
    Ipv4(Ipv4Addr, u16),
    /// IPv6 地址与端口。
    Ipv6(Ipv6Addr, u16),
    /// 域名与端口，由服务端负责解析。
    Domain { host: String, port: u16 },
    /// ICMP Echo 目标（只有 IP，没有端口）。
    Icmp(IpAddr),
    /// 由服务端解析 DNS 查询（没有具体目标地址）。
    Dns,
    /// UDP 目标地址与端口。
    Udp(SocketAddr),
    /// 插件监控探测会话（由服务端 Monitor 插件处理）。
    Monitor,
}

impl TargetAddr {
    /// 返回目标端口；ICMP 目标没有端口，返回 0。
    pub fn port(&self) -> u16 {
        match self {
            TargetAddr::Ipv4(_, port) | TargetAddr::Ipv6(_, port) => *port,
            TargetAddr::Domain { port, .. } => *port,
            TargetAddr::Udp(addr) => addr.port(),
            TargetAddr::Icmp(_) | TargetAddr::Dns | TargetAddr::Monitor => 0,
        }
    }

    /// 将地址编码为 `[addr_type | addr | port]`，不包含消息类型。
    ///
    /// 该函数也被用于生成握手 token 的签名原文，因此客户端与服务端
    /// 必须使用完全相同的编码。
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), ProtocolError> {
        match self {
            TargetAddr::Ipv4(ip, port) => {
                validate_port(*port)?;
                dst.put_u8(ADDR_IPV4);
                dst.put_slice(&ip.octets());
                dst.put_u16(*port);
            }
            TargetAddr::Ipv6(ip, port) => {
                validate_port(*port)?;
                dst.put_u8(ADDR_IPV6);
                dst.put_slice(&ip.octets());
                dst.put_u16(*port);
            }
            TargetAddr::Domain { host, port } => {
                validate_port(*port)?;
                validate_domain(host)?;
                dst.put_u8(ADDR_DOMAIN);
                dst.put_u8(host.len() as u8);
                dst.put_slice(host.as_bytes());
                dst.put_u16(*port);
            }
            TargetAddr::Icmp(ip) => match ip {
                IpAddr::V4(ip) => {
                    dst.put_u8(ADDR_ICMPV4);
                    dst.put_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    dst.put_u8(ADDR_ICMPV6);
                    dst.put_slice(&ip.octets());
                }
            },
            TargetAddr::Dns => dst.put_u8(ADDR_DNS),
            TargetAddr::Monitor => dst.put_u8(ADDR_MONITOR),
            TargetAddr::Udp(addr) => {
                validate_port(addr.port())?;
                match addr {
                    SocketAddr::V4(addr) => {
                        dst.put_u8(ADDR_UDPV4);
                        dst.put_slice(&addr.ip().octets());
                        dst.put_u16(addr.port());
                    }
                    SocketAddr::V6(addr) => {
                        dst.put_u8(ADDR_UDPV6);
                        dst.put_slice(&addr.ip().octets());
                        dst.put_u16(addr.port());
                    }
                }
            }
        }
        Ok(())
    }

    /// 从 `[addr_type | addr | port]` 解码目标地址。
    pub fn decode(src: &mut Bytes) -> Result<Self, ProtocolError> {
        match take_u8(src)? {
            ADDR_IPV4 => {
                let octets = take_array::<4>(src)?;
                let port = take_u16(src)?;
                validate_port(port)?;
                Ok(TargetAddr::Ipv4(Ipv4Addr::from(octets), port))
            }
            ADDR_IPV6 => {
                let octets = take_array::<16>(src)?;
                let port = take_u16(src)?;
                validate_port(port)?;
                Ok(TargetAddr::Ipv6(Ipv6Addr::from(octets), port))
            }
            ADDR_DOMAIN => {
                let len = take_u8(src)? as usize;
                if len == 0 {
                    return Err(ProtocolError::InvalidDomain);
                }
                let raw = take_bytes(src, len)?;
                let host = std::str::from_utf8(&raw)
                    .map_err(|_| ProtocolError::InvalidDomain)?
                    .to_owned();
                validate_domain(&host)?;
                let port = take_u16(src)?;
                validate_port(port)?;
                Ok(TargetAddr::Domain { host, port })
            }
            ADDR_ICMPV4 => {
                let octets = take_array::<4>(src)?;
                Ok(TargetAddr::Icmp(IpAddr::V4(Ipv4Addr::from(octets))))
            }
            ADDR_ICMPV6 => {
                let octets = take_array::<16>(src)?;
                Ok(TargetAddr::Icmp(IpAddr::V6(Ipv6Addr::from(octets))))
            }
            ADDR_DNS => Ok(TargetAddr::Dns),
            ADDR_MONITOR => Ok(TargetAddr::Monitor),
            ADDR_UDPV4 => {
                let octets = take_array::<4>(src)?;
                let port = take_u16(src)?;
                validate_port(port)?;
                Ok(TargetAddr::Udp(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from(octets),
                    port,
                ))))
            }
            ADDR_UDPV6 => {
                let octets = take_array::<16>(src)?;
                let port = take_u16(src)?;
                validate_port(port)?;
                Ok(TargetAddr::Udp(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(octets),
                    port,
                    0,
                    0,
                ))))
            }
            other => Err(ProtocolError::UnknownAddressType(other)),
        }
    }
}

impl From<SocketAddr> for TargetAddr {
    fn from(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(v4) => TargetAddr::Ipv4(*v4.ip(), v4.port()),
            SocketAddr::V6(v6) => TargetAddr::Ipv6(*v6.ip(), v6.port()),
        }
    }
}

impl FromStr for TargetAddr {
    type Err = ProtocolError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value == "dns" || value == "dns://" {
            return Ok(TargetAddr::Dns);
        }
        if value == "monitor" || value == "monitor://" {
            return Ok(TargetAddr::Monitor);
        }

        if let Some(rest) = value.strip_prefix("udp://") {
            let addr = rest
                .parse::<SocketAddr>()
                .map_err(|_| ProtocolError::InvalidAddress(value.to_owned()))?;
            validate_port(addr.port())?;
            return Ok(TargetAddr::Udp(addr));
        }

        if let Some(rest) = value.strip_prefix("icmp://") {
            let rest = rest
                .strip_prefix('[')
                .and_then(|value| value.strip_suffix(']'))
                .unwrap_or(rest);
            let ip = rest
                .parse::<IpAddr>()
                .map_err(|_| ProtocolError::InvalidAddress(value.to_owned()))?;
            return Ok(TargetAddr::Icmp(ip));
        }

        if let Ok(addr) = value.parse::<SocketAddr>() {
            return Ok(TargetAddr::from(addr));
        }

        let (host, port) = value
            .rsplit_once(':')
            .ok_or_else(|| ProtocolError::InvalidAddress(value.to_owned()))?;
        if host.is_empty() || host.contains(':') {
            return Err(ProtocolError::InvalidAddress(value.to_owned()));
        }
        let port: u16 = port
            .parse()
            .map_err(|_| ProtocolError::InvalidAddress(value.to_owned()))?;
        validate_port(port)?;
        validate_domain(host)?;
        Ok(TargetAddr::Domain {
            host: host.to_owned(),
            port,
        })
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TargetAddr::Ipv4(ip, port) => write!(f, "{ip}:{port}"),
            TargetAddr::Ipv6(ip, port) => write!(f, "[{ip}]:{port}"),
            TargetAddr::Domain { host, port } => write!(f, "{host}:{port}"),
            TargetAddr::Icmp(ip) => match ip {
                IpAddr::V4(ip) => write!(f, "icmp://{ip}"),
                IpAddr::V6(ip) => write!(f, "icmp://[{ip}]"),
            },
            TargetAddr::Dns => write!(f, "dns://"),
            TargetAddr::Monitor => write!(f, "monitor://"),
            TargetAddr::Udp(addr) => write!(f, "udp://{addr}"),
        }
    }
}

/// 握手帧：校验 token 并声明本次会话的目标地址。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handshake {
    pub version: u8,
    /// 客户端发送握手时的 Unix 时间（秒），用于服务端判断新鲜度。
    pub timestamp: u64,
    /// 每次握手唯一的随机数，用于服务端识别重放。
    pub nonce: Nonce,
    pub target: TargetAddr,
    pub token: Bytes,
}

impl Handshake {
    /// 使用当前协议版本构造握手帧。
    pub fn new(target: TargetAddr, timestamp: u64, nonce: Nonce, token: impl Into<Bytes>) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            timestamp,
            nonce,
            target,
            token: token.into(),
        }
    }

    /// 计算本握手帧的签名原文。
    pub fn signing_payload(&self) -> Result<BytesMut, ProtocolError> {
        signing_payload(self.version, self.timestamp, &self.nonce, &self.target)
    }
}

/// 构造握手签名原文：`prefix || version || timestamp || nonce || target`。
///
/// 客户端与服务端都必须通过这个函数生成签名原文，避免两边的字段顺序或
/// 编码方式发生漂移。
pub fn signing_payload(
    version: u8,
    timestamp: u64,
    nonce: &Nonce,
    target: &TargetAddr,
) -> Result<BytesMut, ProtocolError> {
    let mut buf = BytesMut::new();
    buf.put_slice(HANDSHAKE_SIGNING_PREFIX);
    buf.put_u8(version);
    buf.put_u64(timestamp);
    buf.put_slice(nonce);
    target.encode(&mut buf)?;
    Ok(buf)
}

/// 隧道消息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Handshake(Handshake),
    Data(Bytes),
    Close,
}

impl Message {
    /// 将消息编码为帧体（不含外层长度前缀）。
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), ProtocolError> {
        match self {
            Message::Handshake(handshake) => {
                if handshake.version != PROTOCOL_VERSION {
                    return Err(ProtocolError::UnsupportedVersion(handshake.version));
                }
                if handshake.token.len() > MAX_TOKEN_LENGTH {
                    return Err(ProtocolError::TokenTooLong(handshake.token.len()));
                }
                dst.put_u8(TAG_HANDSHAKE);
                dst.put_u8(handshake.version);
                dst.put_u64(handshake.timestamp);
                dst.put_slice(&handshake.nonce);
                handshake.target.encode(dst)?;
                dst.put_u8(handshake.token.len() as u8);
                dst.put_slice(&handshake.token);
            }
            Message::Data(payload) => {
                dst.put_u8(TAG_DATA);
                dst.put_slice(payload);
            }
            Message::Close => dst.put_u8(TAG_CLOSE),
        }
        Ok(())
    }

    /// 从帧体（不含外层长度前缀）解码消息。
    pub fn decode(mut src: Bytes) -> Result<Self, ProtocolError> {
        if src.is_empty() {
            return Err(ProtocolError::Empty);
        }
        match take_u8(&mut src)? {
            TAG_HANDSHAKE => {
                let version = take_u8(&mut src)?;
                if version != PROTOCOL_VERSION {
                    return Err(ProtocolError::UnsupportedVersion(version));
                }
                let timestamp = take_u64(&mut src)?;
                let nonce = take_array::<NONCE_LENGTH>(&mut src)?;
                let target = TargetAddr::decode(&mut src)?;
                let token_len = take_u8(&mut src)? as usize;
                let token = take_bytes(&mut src, token_len)?;
                ensure_fully_consumed(&src)?;
                Ok(Message::Handshake(Handshake {
                    version,
                    timestamp,
                    nonce,
                    target,
                    token,
                }))
            }
            TAG_DATA => Ok(Message::Data(src)),
            TAG_CLOSE => {
                ensure_fully_consumed(&src)?;
                Ok(Message::Close)
            }
            other => Err(ProtocolError::UnknownTag(other)),
        }
    }
}

/// 协议解析错误。
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("frame is empty")]
    Empty,
    #[error("unknown message tag: {0:#04x}")]
    UnknownTag(u8),
    #[error("unknown address type: {0:#04x}")]
    UnknownAddressType(u8),
    #[error("truncated frame")]
    Truncated,
    #[error("trailing bytes after message: {0}")]
    TrailingBytes(usize),
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),
    #[error("invalid port: {0}")]
    InvalidPort(u16),
    #[error("invalid domain name")]
    InvalidDomain,
    #[error("domain name too long: {0} bytes")]
    DomainTooLong(usize),
    #[error("token too long: {0} bytes")]
    TokenTooLong(usize),
    #[error("invalid target address: {0}")]
    InvalidAddress(String),
}

fn validate_port(port: u16) -> Result<(), ProtocolError> {
    if port == 0 {
        return Err(ProtocolError::InvalidPort(port));
    }
    Ok(())
}

fn validate_domain(host: &str) -> Result<(), ProtocolError> {
    if host.is_empty() || host.contains(':') || host.contains('[') || host.contains(']') {
        return Err(ProtocolError::InvalidDomain);
    }
    if host.len() > MAX_DOMAIN_LENGTH {
        return Err(ProtocolError::DomainTooLong(host.len()));
    }
    Ok(())
}

fn take_u8(src: &mut Bytes) -> Result<u8, ProtocolError> {
    if src.remaining() < 1 {
        return Err(ProtocolError::Truncated);
    }
    Ok(src.get_u8())
}

fn take_u16(src: &mut Bytes) -> Result<u16, ProtocolError> {
    if src.remaining() < 2 {
        return Err(ProtocolError::Truncated);
    }
    Ok(src.get_u16())
}

fn take_u64(src: &mut Bytes) -> Result<u64, ProtocolError> {
    if src.remaining() < 8 {
        return Err(ProtocolError::Truncated);
    }
    Ok(src.get_u64())
}

fn take_array<const N: usize>(src: &mut Bytes) -> Result<[u8; N], ProtocolError> {
    if src.remaining() < N {
        return Err(ProtocolError::Truncated);
    }
    let mut out = [0u8; N];
    src.copy_to_slice(&mut out);
    Ok(out)
}

fn take_bytes(src: &mut Bytes, len: usize) -> Result<Bytes, ProtocolError> {
    if src.remaining() < len {
        return Err(ProtocolError::Truncated);
    }
    Ok(src.split_to(len))
}

fn ensure_fully_consumed(src: &Bytes) -> Result<(), ProtocolError> {
    if src.has_remaining() {
        return Err(ProtocolError::TrailingBytes(src.remaining()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encoded_target(target: &TargetAddr) -> Bytes {
        let mut buffer = BytesMut::new();
        target.encode(&mut buffer).unwrap();
        buffer.freeze()
    }

    fn decode_target(target: &TargetAddr) -> TargetAddr {
        let mut bytes = encoded_target(target);
        let decoded = TargetAddr::decode(&mut bytes).unwrap();
        assert!(!bytes.has_remaining());
        decoded
    }

    fn assert_message_roundtrip(message: &Message) {
        let mut buffer = BytesMut::new();
        message.encode(&mut buffer).unwrap();
        assert_eq!(Message::decode(buffer.freeze()).unwrap(), *message);
    }

    fn test_handshake(target: TargetAddr) -> Handshake {
        Handshake::new(
            target,
            1_700_000_000,
            [7u8; NONCE_LENGTH],
            Bytes::from_static(b"token"),
        )
    }

    #[test]
    fn ipv4_target_roundtrip() {
        let target = TargetAddr::Ipv4(Ipv4Addr::new(93, 184, 216, 34), 80);
        assert_eq!(decode_target(&target), target);
    }

    #[test]
    fn ipv6_target_roundtrip() {
        let target = TargetAddr::Ipv6("2001:db8::1".parse().unwrap(), 8443);
        assert_eq!(decode_target(&target), target);
    }

    #[test]
    fn domain_target_roundtrip() {
        let target = TargetAddr::Domain {
            host: "example.com".to_owned(),
            port: 443,
        };
        assert_eq!(decode_target(&target), target);
    }

    #[test]
    fn icmp_target_roundtrip() {
        let target = TargetAddr::Icmp("93.184.216.34".parse().unwrap());
        assert_eq!(decode_target(&target), target);
        let target = TargetAddr::Icmp("2001:db8::1".parse().unwrap());
        assert_eq!(decode_target(&target), target);
    }

    #[test]
    fn udp_target_roundtrip() {
        let target = TargetAddr::Udp("1.2.3.4:5353".parse().unwrap());
        assert_eq!(decode_target(&target), target);
        let target = TargetAddr::Udp("[2001:db8::1]:5353".parse().unwrap());
        assert_eq!(decode_target(&target), target);
    }

    #[test]
    fn dns_target_roundtrip() {
        let target = TargetAddr::Dns;
        assert_eq!(decode_target(&target), target);
        assert_eq!("dns://".parse::<TargetAddr>().unwrap(), TargetAddr::Dns);
        assert_eq!("dns".parse::<TargetAddr>().unwrap(), TargetAddr::Dns);
        assert_eq!(TargetAddr::Dns.to_string(), "dns://");
        assert_eq!(TargetAddr::Dns.port(), 0);
    }

    #[test]
    fn monitor_target_roundtrip() {
        assert_eq!(decode_target(&TargetAddr::Monitor), TargetAddr::Monitor);
        assert_eq!(
            "monitor://".parse::<TargetAddr>().unwrap(),
            TargetAddr::Monitor
        );
        assert_eq!(
            "monitor".parse::<TargetAddr>().unwrap(),
            TargetAddr::Monitor
        );
        assert_eq!(TargetAddr::Monitor.to_string(), "monitor://");
        assert_eq!(TargetAddr::Monitor.port(), 0);
    }

    #[test]
    fn parses_and_formats_icmp_targets() {
        assert_eq!(
            "icmp://93.184.216.34".parse::<TargetAddr>().unwrap(),
            TargetAddr::Icmp("93.184.216.34".parse().unwrap())
        );
        assert_eq!(
            "icmp://[2001:db8::1]".parse::<TargetAddr>().unwrap(),
            TargetAddr::Icmp("2001:db8::1".parse().unwrap())
        );
        assert_eq!(
            TargetAddr::Icmp("93.184.216.34".parse().unwrap()).to_string(),
            "icmp://93.184.216.34"
        );
        assert_eq!(
            TargetAddr::Icmp("2001:db8::1".parse().unwrap()).to_string(),
            "icmp://[2001:db8::1]"
        );
        assert_eq!(TargetAddr::Icmp("8.8.8.8".parse().unwrap()).port(), 0);
    }

    #[test]
    fn parses_and_formats_udp_targets() {
        assert_eq!(
            "udp://1.2.3.4:5353".parse::<TargetAddr>().unwrap(),
            TargetAddr::Udp("1.2.3.4:5353".parse().unwrap())
        );
        assert_eq!(
            "udp://[2001:db8::1]:5353".parse::<TargetAddr>().unwrap(),
            TargetAddr::Udp("[2001:db8::1]:5353".parse().unwrap())
        );
        assert_eq!(
            TargetAddr::Udp("1.2.3.4:5353".parse().unwrap()).to_string(),
            "udp://1.2.3.4:5353"
        );
        assert_eq!(
            TargetAddr::Udp("[2001:db8::1]:5353".parse().unwrap()).to_string(),
            "udp://[2001:db8::1]:5353"
        );
        assert_eq!(
            TargetAddr::Udp("1.2.3.4:5353".parse().unwrap()).port(),
            5353
        );
    }

    #[test]
    fn parses_ip_and_domain_targets() {
        assert_eq!(
            "127.0.0.1:80".parse::<TargetAddr>().unwrap(),
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 80)
        );
        assert_eq!(
            "[::1]:443".parse::<TargetAddr>().unwrap(),
            TargetAddr::Ipv6(Ipv6Addr::LOCALHOST, 443)
        );
        assert_eq!(
            "example.com:443".parse::<TargetAddr>().unwrap(),
            TargetAddr::Domain {
                host: "example.com".to_owned(),
                port: 443,
            }
        );
    }

    #[test]
    fn rejects_invalid_targets() {
        for input in [
            "example.com",
            ":80",
            "example.com:0",
            "::1:80",
            "example.com:not-a-port",
            "example.com:70000",
            "udp://1.2.3.4:0",
            "udp://not-an-address",
        ] {
            assert!(
                input.parse::<TargetAddr>().is_err(),
                "`{input}` should be rejected"
            );
        }
    }

    #[test]
    fn formats_targets_for_display() {
        assert_eq!(
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 80).to_string(),
            "127.0.0.1:80"
        );
        assert_eq!(
            "[::1]:443".parse::<TargetAddr>().unwrap().to_string(),
            "[::1]:443"
        );
        assert_eq!(
            "example.com:8080"
                .parse::<TargetAddr>()
                .unwrap()
                .to_string(),
            "example.com:8080"
        );
        assert_eq!(
            "udp://8.8.8.8:53"
                .parse::<TargetAddr>()
                .unwrap()
                .to_string(),
            "udp://8.8.8.8:53"
        );
    }

    #[test]
    fn rejects_zero_port_on_encode() {
        let mut buffer = BytesMut::new();
        assert_eq!(
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 0)
                .encode(&mut buffer)
                .unwrap_err(),
            ProtocolError::InvalidPort(0)
        );
    }

    #[test]
    fn rejects_zero_port_udp_on_encode() {
        let mut buffer = BytesMut::new();
        assert_eq!(
            TargetAddr::Udp("1.2.3.4:0".parse().unwrap())
                .encode(&mut buffer)
                .unwrap_err(),
            ProtocolError::InvalidPort(0)
        );
    }

    #[test]
    fn rejects_too_long_domain() {
        let target = TargetAddr::Domain {
            host: "a".repeat(MAX_DOMAIN_LENGTH + 1),
            port: 80,
        };
        let mut buffer = BytesMut::new();
        assert!(matches!(
            target.encode(&mut buffer),
            Err(ProtocolError::DomainTooLong(_))
        ));
    }

    #[test]
    fn handshake_roundtrip() {
        let target = "example.com:443".parse().unwrap();
        let message = Message::Handshake(test_handshake(target));
        assert_message_roundtrip(&message);

        let Message::Handshake(decoded) = Message::decode({
            let mut buffer = BytesMut::new();
            message.encode(&mut buffer).unwrap();
            buffer.freeze()
        })
        .unwrap() else {
            panic!("expected handshake");
        };
        assert_eq!(decoded.timestamp, 1_700_000_000);
        assert_eq!(decoded.nonce, [7u8; NONCE_LENGTH]);
    }

    #[test]
    fn signing_payload_binds_version_timestamp_nonce_and_target() {
        let target: TargetAddr = "example.com:443".parse().unwrap();
        let base = signing_payload(
            PROTOCOL_VERSION,
            1_700_000_000,
            &[1u8; NONCE_LENGTH],
            &target,
        )
        .unwrap();

        let same = signing_payload(
            PROTOCOL_VERSION,
            1_700_000_000,
            &[1u8; NONCE_LENGTH],
            &target,
        )
        .unwrap();
        assert_eq!(base, same);

        for changed in [
            signing_payload(
                PROTOCOL_VERSION,
                1_700_000_001,
                &[1u8; NONCE_LENGTH],
                &target,
            )
            .unwrap(),
            signing_payload(
                PROTOCOL_VERSION,
                1_700_000_000,
                &[2u8; NONCE_LENGTH],
                &target,
            )
            .unwrap(),
            signing_payload(
                PROTOCOL_VERSION.wrapping_add(1),
                1_700_000_000,
                &[1u8; NONCE_LENGTH],
                &target,
            )
            .unwrap(),
            signing_payload(
                PROTOCOL_VERSION,
                1_700_000_000,
                &[1u8; NONCE_LENGTH],
                &"example.com:80".parse().unwrap(),
            )
            .unwrap(),
        ] {
            assert_ne!(base, changed);
        }

        let handshake = Handshake::new(target, 1_700_000_000, [1u8; NONCE_LENGTH], Bytes::new());
        assert_eq!(handshake.signing_payload().unwrap(), base);
    }

    #[test]
    fn data_and_close_roundtrip() {
        assert_message_roundtrip(&Message::Data(Bytes::from_static(b"hello")));
        assert_message_roundtrip(&Message::Data(Bytes::new()));
        assert_message_roundtrip(&Message::Close);
    }

    #[test]
    fn empty_frame_is_rejected() {
        assert_eq!(
            Message::decode(Bytes::new()).unwrap_err(),
            ProtocolError::Empty
        );
    }

    #[test]
    fn unknown_tag_is_rejected() {
        assert_eq!(
            Message::decode(Bytes::from_static(&[0xAA])).unwrap_err(),
            ProtocolError::UnknownTag(0xAA)
        );
    }

    #[test]
    fn unsupported_version_is_rejected() {
        let bytes = Bytes::from_static(&[0x01, 99, 0x01, 127, 0, 0, 1, 0, 80, 0]);
        assert_eq!(
            Message::decode(bytes).unwrap_err(),
            ProtocolError::UnsupportedVersion(99)
        );
    }

    #[test]
    fn truncated_frames_are_rejected() {
        let target = "example.com:443".parse().unwrap();
        let message = Message::Handshake(test_handshake(target));
        let mut buffer = BytesMut::new();
        message.encode(&mut buffer).unwrap();
        let full = buffer.freeze();

        for length in 1..full.len() {
            assert!(
                Message::decode(full.slice(..length)).is_err(),
                "a frame truncated to {length} bytes must be rejected"
            );
        }
    }

    #[test]
    fn trailing_bytes_are_rejected() {
        let mut buffer = BytesMut::new();
        Message::Close.encode(&mut buffer).unwrap();
        buffer.put_u8(0x00);
        assert_eq!(
            Message::decode(buffer.freeze()).unwrap_err(),
            ProtocolError::TrailingBytes(1)
        );
    }

    #[test]
    fn invalid_domain_utf8_is_rejected() {
        let bytes = Bytes::from_static(&[
            0x01,
            PROTOCOL_VERSION,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0, // timestamp
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0, // nonce
            0x03,
            2,
            0xFF,
            0xFE,
            0,
            80,
            0,
        ]);
        assert_eq!(
            Message::decode(bytes).unwrap_err(),
            ProtocolError::InvalidDomain
        );
    }

    #[test]
    fn zero_port_on_wire_is_rejected() {
        let bytes = Bytes::from_static(&[
            0x01,
            PROTOCOL_VERSION,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0, // timestamp
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0, // nonce
            0x01,
            127,
            0,
            0,
            1,
            0,
            0,
            0,
        ]);
        assert_eq!(
            Message::decode(bytes).unwrap_err(),
            ProtocolError::InvalidPort(0)
        );
    }

    #[test]
    fn rejects_invalid_handshake_version_on_encode() {
        let mut buffer = BytesMut::new();
        let unsupported = PROTOCOL_VERSION.wrapping_add(1);
        let message = Message::Handshake(Handshake {
            version: unsupported,
            timestamp: 1_700_000_000,
            nonce: [0u8; NONCE_LENGTH],
            target: "example.com:80".parse().unwrap(),
            token: Bytes::new(),
        });
        assert_eq!(
            message.encode(&mut buffer).unwrap_err(),
            ProtocolError::UnsupportedVersion(unsupported)
        );
    }
}
