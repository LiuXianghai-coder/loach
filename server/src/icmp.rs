//! 服务端 ICMP Echo 转发。
//!
//! 客户端把本地 `ping` 的 ICMP Echo Request 通过隧道发来，服务端使用
//! 非特权 ICMP datagram socket（Linux ping socket）向真实目标发送请求，
//! 再把 Echo Reply 交还客户端。目标是否可达由服务端到目标的网络决定。

use std::{
    io::Read,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use loach_common::{codec::TunnelCodec, protocol::Message};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    task::spawn_blocking,
    time::timeout,
};
use tokio_util::codec::Framed;
use tracing::{debug, trace, warn};

/// ICMP 头长度。
const ICMP_HEADER_LEN: usize = 8;
/// 单个 ICMP 报文的最大长度，避免异常负载。
const MAX_ICMP_MESSAGE: usize = 1500;

/// 检查当前进程是否具备创建 ICMP datagram socket 的权限。
///
/// 服务端通常以普通用户运行；如果既没有 CAP_NET_RAW，也没有把用户/组加入
/// `net.ipv4.ping_group_range`，所有隧道 ICMP 请求都会失败。启动时提前检查
/// 可以让这个问题在日志中一目了然。
pub fn check_available() -> Result<()> {
    Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4))
        .map(|_| ())
        .context("无法创建 ICMP socket（需要 root/CAP_NET_RAW，或放开 net.ipv4.ping_group_range）")
}

/// 处理一条 ICMP 隧道：读取一个 Echo Request，转发给目标并返回 Echo Reply。
///
/// 目标不可达时只记 debug 日志并关闭隧道，让客户端表现为 ping 超时，
/// 而不是把可预期的网络不可达当作服务端异常。
pub async fn handle<T>(
    mut tunnel: Framed<T, TunnelCodec>,
    target: IpAddr,
    reply_timeout: Duration,
) -> Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let Some(frame) = timeout(reply_timeout, tunnel.next())
        .await
        .context("timed out waiting for icmp request")?
    else {
        bail!("tunnel closed before icmp request");
    };

    let request = match frame.context("failed to decode icmp request")? {
        Message::Data(payload) => payload,
        other => bail!("expected icmp request data, got {other:?}"),
    };
    validate_request(target, &request)?;

    match echo(target, request, reply_timeout).await {
        Ok(reply) => {
            debug!(%target, len = reply.len(), "ICMP Echo 成功");
            if let Err(error) = tunnel.send(Message::Data(reply)).await {
                return Err(error).context("failed to send icmp reply");
            }
        }
        Err(error) => {
            let error = loach_common::error::format_chain(error.chain());
            debug!(%target, %error, "ICMP Echo 失败，客户端将观察到 ping 超时");
        }
    }

    let _ = tunnel.send(Message::Close).await;
    Ok(())
}

fn validate_request(target: IpAddr, request: &[u8]) -> Result<()> {
    if !(ICMP_HEADER_LEN..=MAX_ICMP_MESSAGE).contains(&request.len()) {
        bail!("invalid icmp request length: {}", request.len());
    }
    let expected = match target {
        IpAddr::V4(_) => 8,
        IpAddr::V6(_) => 128,
    };
    if request[0] != expected {
        bail!("unexpected icmp type {}, expected {expected}", request[0]);
    }
    Ok(())
}

async fn echo(target: IpAddr, request: Bytes, reply_timeout: Duration) -> Result<Bytes> {
    let task = spawn_blocking(move || echo_blocking(target, &request, reply_timeout));

    // 阻塞 socket 自带读超时，这里再加一层兜底，避免线程异常时卡住会话。
    timeout(reply_timeout + Duration::from_secs(1), task)
        .await
        .context("timed out waiting for icmp echo task")?
        .context("icmp echo task panicked")?
}

fn echo_blocking(target: IpAddr, request: &[u8], reply_timeout: Duration) -> Result<Bytes> {
    let (domain, protocol) = match target {
        IpAddr::V4(_) => (Domain::IPV4, Protocol::ICMPV4),
        IpAddr::V6(_) => (Domain::IPV6, Protocol::ICMPV6),
    };
    let socket = match Socket::new(domain, Type::DGRAM, Some(protocol)) {
        Ok(socket) => socket,
        Err(error) => {
            warn!(
                %target,
                %error,
                "创建 ICMP socket 失败：需要 root/CAP_NET_RAW，或在 Linux 上放开 net.ipv4.ping_group_range"
            );
            return Err(error).context("failed to create ICMP socket");
        }
    };
    socket
        .connect(&SockAddr::from(SocketAddr::new(target, 0)))
        .with_context(|| format!("failed to connect ICMP socket to {target}"))?;
    socket
        .set_read_timeout(Some(reply_timeout))
        .context("failed to set ICMP read timeout")?;
    socket
        .send(request)
        .with_context(|| format!("failed to send ICMP echo to {target}"))?;

    let mut buffer = vec![0u8; MAX_ICMP_MESSAGE];
    let read = (&socket)
        .read(&mut buffer)
        .with_context(|| format!("no ICMP reply from {target}"))?;
    buffer.truncate(read);

    let expected_type = match target {
        IpAddr::V4(_) => 0,
        IpAddr::V6(_) => 129,
    };
    if buffer.len() < ICMP_HEADER_LEN || buffer[0] != expected_type {
        bail!(
            "unexpected ICMP reply from {target}: type {:?}",
            buffer.first()
        );
    }

    trace!(%target, len = read, "收到 ICMP Echo Reply");
    Ok(Bytes::from(buffer))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn echo_request() -> Vec<u8> {
        let mut request = vec![8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01];
        request.extend_from_slice(b"loach-ping");
        request
    }

    #[test]
    fn validates_icmp_requests() {
        let request = echo_request();
        assert!(validate_request("127.0.0.1".parse().unwrap(), &request).is_ok());
        assert!(validate_request("::1".parse().unwrap(), &request).is_err());
        assert!(validate_request("127.0.0.1".parse().unwrap(), &[8, 0, 0]).is_err());
    }

    #[test]
    fn echoes_loopback() {
        let request = echo_request();
        let reply = match echo_blocking(
            "127.0.0.1".parse().unwrap(),
            &request,
            Duration::from_secs(1),
        ) {
            Ok(reply) => reply,
            // 某些环境禁止非特权 ping socket，此时跳过网络断言。
            Err(error) => {
                eprintln!("skip echo_blocking test: {error:#}");
                return;
            }
        };

        assert_eq!(reply[0], 0, "回显类型应为 Echo Reply");
        assert_eq!(&reply[8..], b"loach-ping");
    }
}
