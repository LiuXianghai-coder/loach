//! 服务端 UDP 数据报转发。
//!
//! 客户端为每条 UDP 五元组打开一条 mux stream：隧道里的每个 `Data` 帧是
//! 一个完整的数据报，服务端用连通的 UDP socket 原样发送给目标；目标返回
//! 的数据报再封装成 `Data` 帧发回客户端。服务端不保存目标地址，也不重排
//! 或合并数据报。

use std::{io::ErrorKind, net::SocketAddr, time::Duration};

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use loach_common::{codec::TunnelCodec, protocol::Message};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::UdpSocket,
    time::timeout,
};
use tokio_util::codec::Framed;
use tracing::{debug, trace};

/// 单个 UDP 数据报的最大接收长度。
const MAX_DATAGRAM_SIZE: usize = 65_535;

/// 处理一条 UDP 隧道：在隧道帧与真实 UDP socket 之间双向转发数据报。
pub async fn handle<T>(
    mut tunnel: Framed<T, TunnelCodec>,
    target: SocketAddr,
    idle_timeout: Duration,
) -> Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let bind = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind)
        .await
        .context("failed to bind udp socket")?;
    socket
        .connect(target)
        .await
        .with_context(|| format!("failed to connect udp socket to {target}"))?;
    debug!(
        %target,
        local = ?socket.local_addr().ok(),
        "UDP 会话已建立"
    );

    let mut buffer = vec![0u8; MAX_DATAGRAM_SIZE];
    loop {
        tokio::select! {
            frame = timeout(idle_timeout, tunnel.next()) => {
                match frame {
                    Err(_) => {
                        debug!(%target, "等待 UDP 隧道数据超时，关闭会话");
                        break;
                    }
                    Ok(None) => {
                        debug!(%target, "UDP 隧道已关闭");
                        break;
                    }
                    Ok(Some(Err(error))) => {
                        return Err(error).context("failed to decode udp tunnel frame");
                    }
                    Ok(Some(Ok(Message::Data(payload)))) => {
                        trace!(%target, len = payload.len(), "隧道 -> 目标 UDP 数据报");
                        match timeout(idle_timeout, socket.send(&payload)).await {
                            Ok(Ok(_)) => {}
                            Ok(Err(error)) if error.kind() == ErrorKind::ConnectionRefused => {
                                debug!(%target, %error, "目标端口不可达，关闭 UDP 会话");
                                break;
                            }
                            Ok(Err(error)) => {
                                return Err(error).context("failed to send udp datagram");
                            }
                            Err(_) => {
                                debug!(%target, "发送 UDP 数据报超时");
                                break;
                            }
                        }
                    }
                    Ok(Some(Ok(Message::Close))) => {
                        debug!(%target, "客户端关闭 UDP 会话");
                        break;
                    }
                    Ok(Some(Ok(Message::Handshake(_)))) => {
                        return Err(anyhow!(
                            "unexpected handshake frame after session was established"
                        ));
                    }
                }
            }
            received = timeout(idle_timeout, socket.recv(&mut buffer)) => {
                match received {
                    Err(_) => {
                        debug!(%target, "等待 UDP 响应超时，关闭会话");
                        break;
                    }
                    Ok(Err(error)) if error.kind() == ErrorKind::ConnectionRefused => {
                        debug!(%target, %error, "目标端口不可达，关闭 UDP 会话");
                        break;
                    }
                    Ok(Err(error)) => {
                        return Err(error).context("failed to receive udp datagram");
                    }
                    Ok(Ok(read)) => {
                        // UDP 的 0 长度数据报是合法的，需要原样转发。
                        trace!(%target, len = read, "目标 -> 隧道 UDP 数据报");
                        let frame = Message::Data(Bytes::copy_from_slice(&buffer[..read]));
                        match timeout(idle_timeout, tunnel.send(frame)).await {
                            Ok(Ok(())) => {}
                            Ok(Err(error)) => {
                                return Err(error).context(
                                    "failed to send udp datagram through tunnel",
                                );
                            }
                            Err(_) => {
                                debug!(%target, "发送 UDP 隧道帧超时");
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    let _ = timeout(idle_timeout, tunnel.send(Message::Close)).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::timeout;

    #[tokio::test]
    async fn forwards_datagrams_between_tunnel_and_target() {
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            let (read, peer) = target.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..read], b"ping");
            target.send_to(b"pong", peer).await.unwrap();
        });

        let (client_io, server_io) = tokio::io::duplex(8 * 1024);
        let handler = tokio::spawn(handle(
            Framed::new(server_io, TunnelCodec::new()),
            target_addr,
            Duration::from_secs(2),
        ));

        let mut client = Framed::new(client_io, TunnelCodec::new());
        client
            .send(Message::Data(Bytes::from_static(b"ping")))
            .await
            .unwrap();
        match timeout(Duration::from_secs(2), client.next())
            .await
            .expect("timed out waiting for udp response")
            .expect("tunnel closed before udp response")
            .expect("failed to decode udp response")
        {
            Message::Data(payload) => assert_eq!(&payload[..], b"pong"),
            other => panic!("unexpected frame: {other:?}"),
        }

        client.send(Message::Close).await.unwrap();
        match timeout(Duration::from_secs(2), client.next())
            .await
            .expect("timed out waiting for close")
            .expect("tunnel closed before close frame")
            .expect("failed to decode close frame")
        {
            Message::Close => {}
            other => panic!("unexpected frame: {other:?}"),
        }

        timeout(Duration::from_secs(2), handler)
            .await
            .expect("udp handler timed out")
            .unwrap()
            .unwrap();
        echo.await.unwrap();
    }
}
