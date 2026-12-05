//! 双向全双工转发：在隧道帧与真实 TCP 流之间搬运数据。

use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use loach_common::{codec::TunnelCodec, protocol::Message};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};
use tokio_util::{codec::Framed, sync::CancellationToken};
use tracing::{debug, trace};

/// 单次转发读取的字节数。
///
/// 较大的块可以减少每帧的编解码、flush 与定时器开销；yamux 的发送单元也
/// 同步调到 64 KiB。
const RELAY_BUFFER_SIZE: usize = 64 * 1024;

/// 一次会话的转发统计。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RelayStats {
    /// 客户端发往目标服务器的字节数。
    pub client_to_upstream: u64,
    /// 目标服务器发回客户端的字节数。
    pub upstream_to_client: u64,
}

/// 在隧道连接与目标连接之间双向转发数据。
///
/// 隧道侧的 [`Message::Close`] 视为客户端半关闭，会关闭目标连接的写方向；
/// 目标连接读到 EOF 时会向客户端发送 [`Message::Close`]。
///
/// 两个方向通过 [`tokio::join!`] 并行运行：某一方向失败时不会直接丢弃
/// 另一方向正在发送的帧（否则对端可能读到半帧），而是通过
/// [`CancellationToken`] 通知对方在两次收发之间停止，保证隧道上的帧始终完整。
pub async fn relay<T, U>(
    tunnel: Framed<T, TunnelCodec>,
    upstream: U,
    idle_timeout: Duration,
) -> Result<RelayStats>
where
    T: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (mut tunnel_sink, mut tunnel_stream) = tunnel.split();
    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);
    let cancel = CancellationToken::new();
    let cancel_reader = cancel.clone();
    let cancel_writer = cancel.clone();

    let client_to_upstream = async {
        let mut total = 0u64;
        let mut result = Ok(());
        loop {
            if cancel_reader.is_cancelled() {
                debug!(bytes = total, "收到停止信号，结束隧道 -> 目标转发");
                break;
            }
            let next = tokio::select! {
                _ = cancel_reader.cancelled() => {
                    debug!(bytes = total, "收到停止信号，结束隧道 -> 目标转发");
                    break;
                }
                next = timeout(idle_timeout, tunnel_stream.next()) => match next {
                    Ok(next) => next,
                    Err(_) => {
                        result = Err(anyhow!("timed out waiting for tunnel data"));
                        break;
                    }
                },
            };

            let Some(frame) = next else {
                debug!(bytes = total, "隧道连接已结束");
                break;
            };

            match frame {
                Ok(Message::Data(payload)) => {
                    total += payload.len() as u64;
                    trace!(len = payload.len(), total, "隧道 -> 目标数据帧");
                    match timeout(idle_timeout, upstream_write.write_all(&payload)).await {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => {
                            result = Err(error).context("failed to write to upstream");
                            break;
                        }
                        Err(_) => {
                            result = Err(anyhow!("timed out writing to upstream"));
                            break;
                        }
                    }
                }
                Ok(Message::Close) => {
                    debug!(bytes = total, "收到客户端 Close 帧");
                    break;
                }
                Ok(Message::Handshake(_)) => {
                    result = Err(anyhow!(
                        "unexpected handshake frame after session was established"
                    ));
                    break;
                }
                Err(error) => {
                    result = Err(error).context("failed to decode tunnel frame");
                    break;
                }
            }
        }

        // 半关闭目标连接的写方向；失败只记录，避免覆盖真正的错误。
        match timeout(idle_timeout, upstream_write.shutdown()).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => debug!(bytes = total, %error, "关闭目标连接写方向失败"),
            Err(_) => debug!(bytes = total, "关闭目标连接写方向超时"),
        }
        if result.is_err() {
            cancel.cancel();
        }
        (result, total)
    };

    let upstream_to_client = async {
        let mut buffer = vec![0u8; RELAY_BUFFER_SIZE];
        let mut total = 0u64;
        let mut result = Ok(());
        loop {
            if cancel_writer.is_cancelled() {
                debug!(bytes = total, "收到停止信号，结束目标 -> 隧道转发");
                break;
            }
            let read = tokio::select! {
                _ = cancel_writer.cancelled() => {
                    debug!(bytes = total, "收到停止信号，结束目标 -> 隧道转发");
                    break;
                }
                read = timeout(idle_timeout, upstream_read.read(&mut buffer)) => match read {
                    Ok(read) => read,
                    Err(_) => {
                        result = Err(anyhow!("timed out waiting for upstream data"));
                        break;
                    }
                },
            };

            let read = match read {
                Ok(read) => read,
                Err(error) => {
                    result = Err(error).context("failed to read from upstream");
                    break;
                }
            };
            if read == 0 {
                debug!(bytes = total, "目标主机读到 EOF，发送 Close 帧");
                break;
            }
            total += read as u64;
            trace!(len = read, total, "目标 -> 隧道数据帧");

            let frame = Message::Data(Bytes::copy_from_slice(&buffer[..read]));
            match timeout(idle_timeout, tunnel_sink.send(frame)).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    result = Err(error).context("failed to send data through tunnel");
                    break;
                }
                Err(_) => {
                    result = Err(anyhow!("timed out sending data through tunnel"));
                    break;
                }
            }
        }

        // 无论成功还是失败，都尽量发送 Close，让客户端干净地结束读取。
        match timeout(idle_timeout, tunnel_sink.send(Message::Close)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => debug!(%error, "发送 Close 帧失败"),
            Err(_) => debug!("发送 Close 帧超时"),
        }
        if result.is_err() {
            cancel.cancel();
        }
        (result, total)
    };

    let ((client_result, client_to_upstream), (upstream_result, upstream_to_client)) =
        tokio::join!(client_to_upstream, upstream_to_client);

    client_result?;
    upstream_result?;

    Ok(RelayStats {
        client_to_upstream,
        upstream_to_client,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn relays_data_in_both_directions_until_close() {
        let (tunnel_server_side, tunnel_client_side) = tokio::io::duplex(8 * 1024);
        let (upstream_proxy_side, upstream_echo_side) = tokio::io::duplex(8 * 1024);

        let echo = tokio::spawn(async move {
            let mut echo_side = upstream_echo_side;
            let mut buffer = [0u8; 1024];
            loop {
                let read = echo_side.read(&mut buffer).await.unwrap();
                if read == 0 {
                    break;
                }
                echo_side.write_all(&buffer[..read]).await.unwrap();
            }
        });

        let client = tokio::spawn(async move {
            let mut framed = Framed::new(tunnel_client_side, TunnelCodec::new());
            framed
                .send(Message::Data(Bytes::from_static(b"ping")))
                .await
                .unwrap();
            framed.send(Message::Close).await.unwrap();

            let mut received = Vec::new();
            while let Some(frame) = framed.next().await {
                match frame.unwrap() {
                    Message::Data(payload) => received.extend_from_slice(&payload),
                    Message::Close => break,
                    other => panic!("unexpected frame: {other:?}"),
                }
            }
            received
        });

        let stats = timeout(
            Duration::from_secs(5),
            relay(
                Framed::new(tunnel_server_side, TunnelCodec::new()),
                upstream_proxy_side,
                Duration::from_secs(5),
            ),
        )
        .await
        .expect("relay timed out")
        .unwrap();

        assert_eq!(
            stats,
            RelayStats {
                client_to_upstream: 4,
                upstream_to_client: 4,
            }
        );
        assert_eq!(client.await.unwrap(), b"ping");
        echo.await.unwrap();
    }

    #[tokio::test]
    async fn sends_close_frame_when_upstream_closes_first() {
        let (tunnel_server_side, tunnel_client_side) = tokio::io::duplex(8 * 1024);
        let (upstream_proxy_side, mut upstream_target_side) = tokio::io::duplex(8 * 1024);

        // 目标主机先关闭写方向：服务端应把 Close 帧发给客户端。
        upstream_target_side.shutdown().await.unwrap();

        let client = tokio::spawn(async move {
            let mut framed = Framed::new(tunnel_client_side, TunnelCodec::new());
            framed
                .send(Message::Data(Bytes::from_static(b"request")))
                .await
                .unwrap();

            while let Some(frame) = framed.next().await {
                match frame.expect("tunnel frames should stay well-formed") {
                    Message::Data(_) => {}
                    Message::Close => return true,
                    other => panic!("unexpected frame: {other:?}"),
                }
            }
            false
        });

        // 保持目标端可读，让服务端的写方向正常工作。
        let target = tokio::spawn(async move {
            let mut buffer = [0u8; 64];
            while upstream_target_side.read(&mut buffer).await.unwrap_or(0) > 0 {}
        });

        timeout(
            Duration::from_secs(5),
            relay(
                Framed::new(tunnel_server_side, TunnelCodec::new()),
                upstream_proxy_side,
                Duration::from_secs(5),
            ),
        )
        .await
        .expect("relay timed out")
        .unwrap();

        assert!(client.await.unwrap());
        target.abort();
    }
}
