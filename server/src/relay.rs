//! 双向全双工转发：在隧道帧与真实 TCP 流之间搬运数据。

use std::time::Duration;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use loach_common::{codec::TunnelCodec, protocol::Message};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};
use tokio_util::codec::Framed;
use tracing::{debug, trace};

const RELAY_BUFFER_SIZE: usize = 16 * 1024;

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

    let client_to_upstream = async {
        let mut total = 0u64;
        loop {
            let Some(frame) = timeout(idle_timeout, tunnel_stream.next())
                .await
                .context("timed out waiting for tunnel data")?
            else {
                debug!(bytes = total, "隧道连接已结束");
                break;
            };

            match frame.context("failed to decode tunnel frame")? {
                Message::Data(payload) => {
                    total += payload.len() as u64;
                    trace!(len = payload.len(), total, "隧道 -> 目标数据帧");
                    upstream_write
                        .write_all(&payload)
                        .await
                        .context("failed to write to upstream")?;
                }
                Message::Close => {
                    debug!(bytes = total, "收到客户端 Close 帧");
                    break;
                }
                Message::Handshake(_) => {
                    bail!("unexpected handshake frame after session was established")
                }
            }
        }
        debug!(bytes = total, "关闭目标连接写方向");
        upstream_write
            .shutdown()
            .await
            .context("failed to shut down upstream writer")?;
        Ok::<u64, anyhow::Error>(total)
    };

    let upstream_to_client = async {
        let mut buffer = vec![0u8; RELAY_BUFFER_SIZE];
        let mut total = 0u64;
        loop {
            let read = timeout(idle_timeout, upstream_read.read(&mut buffer))
                .await
                .context("timed out waiting for upstream data")?
                .context("failed to read from upstream")?;
            if read == 0 {
                debug!(bytes = total, "目标主机读到 EOF，发送 Close 帧");
                break;
            }
            total += read as u64;
            trace!(len = read, total, "目标 -> 隧道数据帧");
            tunnel_sink
                .send(Message::Data(Bytes::copy_from_slice(&buffer[..read])))
                .await
                .context("failed to send data through tunnel")?;
        }
        tunnel_sink
            .send(Message::Close)
            .await
            .context("failed to send close frame")?;
        Ok::<u64, anyhow::Error>(total)
    };

    let (client_to_upstream, upstream_to_client) =
        tokio::try_join!(client_to_upstream, upstream_to_client)?;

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
}
