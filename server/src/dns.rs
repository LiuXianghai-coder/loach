//! 服务端 DNS 解析：把客户端发来的 DNS 查询转发给上游解析器。
//!
//! 客户端选择 `[dns] mode = "server"` 时，本地 DNS 查询会经隧道原样发来。
//! 服务端使用自己的上游 DNS 完成解析并返回原始响应，使应用拿到的地址与
//! 服务端网络视角一致。

use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use loach_common::{codec::TunnelCodec, protocol::Message};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::UdpSocket,
    time::timeout,
};
use tokio_util::codec::Framed;
use tracing::{debug, warn};

/// DNS 报文头长度。
const DNS_HEADER_LEN: usize = 12;
/// 单个 DNS 报文的最大长度（含 EDNS0 常见上限）。
const MAX_DNS_MESSAGE: usize = 4096;
/// 单个上游的一次查询超时。
///
/// 正常情况下解析器在几百毫秒内返回；较短的超时便于在丢包或上游不可达时
/// 快速回退到下一个上游/重试。客户端等待响应的超时是 10 秒。
const UPSTREAM_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(2500);
/// 所有上游尝试的总预算，需小于客户端的 10 秒等待时间。
const UPSTREAM_TOTAL_TIMEOUT: Duration = Duration::from_millis(8000);
/// 单次查询最多尝试次数，避免上游立即返回错误时在预算内产生查询风暴。
const MAX_UPSTREAM_ATTEMPTS: usize = 6;

/// 处理一条 DNS 隧道：读取一个查询，转发给上游并返回响应。
pub async fn handle<T>(
    mut tunnel: Framed<T, TunnelCodec>,
    upstreams: &[SocketAddr],
    reply_timeout: Duration,
) -> Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let Some(frame) = timeout(reply_timeout, tunnel.next())
        .await
        .context("timed out waiting for dns query")?
    else {
        bail!("tunnel closed before dns query");
    };

    let query = match frame.context("failed to decode dns query")? {
        Message::Data(payload) => payload,
        other => bail!("expected dns query data, got {other:?}"),
    };
    if !(DNS_HEADER_LEN..=MAX_DNS_MESSAGE).contains(&query.len()) {
        bail!("invalid dns query length: {}", query.len());
    }

    let question = loach_common::dns::question_name(&query)
        .unwrap_or_else(|| "<invalid dns query>".to_owned());
    if upstreams.is_empty() {
        warn!(
            %question,
            "收到 DNS 查询，但没有可用的上游解析器（请设置 [dns] upstream 或检查系统 /etc/resolv.conf）"
        );
        let _ = tunnel.send(Message::Close).await;
        return Ok(());
    }
    debug!(?upstreams, %question, "转发 DNS 查询");

    match resolve(upstreams, query, reply_timeout).await {
        Ok(response) => {
            debug!(
                %question,
                answers = ?loach_common::dns::answer_addresses(&response),
                len = response.len(),
                "DNS 查询解析成功"
            );
            if let Err(error) = tunnel.send(Message::Data(response)).await {
                debug!(%question, %error, "发送 DNS 响应失败");
            }
        }
        Err(error) => {
            let error = loach_common::error::format_chain(error.chain());
            debug!(%question, %error, "DNS 查询解析失败");
        }
    }

    let _ = tunnel.send(Message::Close).await;
    Ok(())
}

/// 依次尝试上游解析器；单个上游失败后重试，直到总预算用尽。
async fn resolve(upstreams: &[SocketAddr], query: Bytes, reply_timeout: Duration) -> Result<Bytes> {
    resolve_with_timeouts(
        upstreams,
        query,
        reply_timeout.min(UPSTREAM_TOTAL_TIMEOUT),
        UPSTREAM_ATTEMPT_TIMEOUT,
    )
    .await
}

async fn resolve_with_timeouts(
    upstreams: &[SocketAddr],
    query: Bytes,
    total_timeout: Duration,
    attempt_timeout: Duration,
) -> Result<Bytes> {
    if upstreams.is_empty() {
        bail!("no dns upstream available");
    }
    let deadline = Instant::now() + total_timeout;
    let mut last_error = None;
    let mut attempt = 0usize;
    loop {
        if attempt >= MAX_UPSTREAM_ATTEMPTS {
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let upstream = upstreams[attempt % upstreams.len()];
        let per_try = attempt_timeout.min(remaining);
        match resolve_once(upstream, query.clone(), per_try).await {
            Ok(response) => return Ok(response),
            Err(error) => {
                debug!(%upstream, %error, "DNS 上游查询失败，尝试下一个/重试");
                last_error = Some(error);
            }
        }
        attempt += 1;
    }
    Err(last_error.unwrap_or_else(|| anyhow!("no dns upstream attempt completed")))
}

async fn resolve_once(
    upstream: SocketAddr,
    query: Bytes,
    reply_timeout: Duration,
) -> Result<Bytes> {
    let bind = if upstream.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind)
        .await
        .context("failed to bind dns socket")?;
    socket
        .connect(upstream)
        .await
        .with_context(|| format!("failed to connect dns upstream {upstream}"))?;
    socket
        .send(&query)
        .await
        .context("failed to send dns query")?;

    let mut buffer = vec![0u8; MAX_DNS_MESSAGE];
    let read = timeout(reply_timeout, socket.recv(&mut buffer))
        .await
        .context("timed out waiting for dns response")?
        .context("failed to receive dns response")?;
    if read < DNS_HEADER_LEN {
        bail!("dns response too short: {read} bytes");
    }
    // 校验事务 ID，避免把过期/串线的响应交给客户端。
    if buffer[..2] != query[..2] {
        bail!("dns response transaction id mismatch");
    }

    buffer.truncate(read);
    Ok(Bytes::from(buffer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn forwards_query_and_returns_upstream_bytes_unchanged() {
        let responder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = responder.local_addr().unwrap();

        let query = Bytes::from_static(&[0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        // 上游返回一个带额外字节的响应；服务端必须原样透传，不能改写答案。
        let mut expected = query.to_vec();
        expected[2] |= 0x80;
        expected.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let sent = expected.clone();
        let expected_query = query.clone();

        let server = tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            let (read, peer) = responder.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..read], &expected_query[..]);
            responder.send_to(&sent, peer).await.unwrap();
        });

        let response = resolve_with_timeouts(
            &[upstream],
            query,
            Duration::from_secs(2),
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(&response[..], &expected[..]);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn falls_back_to_next_upstream() {
        // 第一个上游只绑定、不读取也不回复，模拟不可达的解析器。
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();
        let responder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = responder.local_addr().unwrap();

        let query = Bytes::from_static(&[0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        let mut expected = query.to_vec();
        expected[2] |= 0x80;
        let sent = expected.clone();
        let server = tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            let (_, peer) = responder.recv_from(&mut buffer).await.unwrap();
            responder.send_to(&sent, peer).await.unwrap();
        });

        let response = resolve_with_timeouts(
            &[silent_addr, upstream],
            query,
            Duration::from_secs(1),
            Duration::from_millis(100),
        )
        .await
        .unwrap();
        assert_eq!(&response[..], &expected[..]);
        server.await.unwrap();
        drop(silent);
    }

    #[tokio::test]
    async fn retries_after_lost_packet() {
        let responder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = responder.local_addr().unwrap();

        let query = Bytes::from_static(&[0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        let mut expected = query.to_vec();
        expected[2] |= 0x80;
        let sent = expected.clone();
        let server = tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            // 丢弃第一次查询，模拟 UDP 丢包。
            responder.recv_from(&mut buffer).await.unwrap();
            let (_, peer) = responder.recv_from(&mut buffer).await.unwrap();
            responder.send_to(&sent, peer).await.unwrap();
        });

        let response = resolve_with_timeouts(
            &[upstream],
            query,
            Duration::from_secs(1),
            Duration::from_millis(100),
        )
        .await
        .unwrap();
        assert_eq!(&response[..], &expected[..]);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_mismatched_transaction_id() {
        let responder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = responder.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            let (_, peer) = responder.recv_from(&mut buffer).await.unwrap();
            responder
                .send_to(&[0xaa; DNS_HEADER_LEN], peer)
                .await
                .unwrap();
        });

        let query = Bytes::from_static(&[0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert!(
            resolve_with_timeouts(
                &[upstream],
                query,
                Duration::from_millis(100),
                Duration::from_millis(30),
            )
            .await
            .is_err()
        );
        server.await.unwrap();
    }
}
