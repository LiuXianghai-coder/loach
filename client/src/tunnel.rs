//! 与 Server 建立隧道连接、完成握手，并在本地流与隧道之间双向转发。

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use futures_util::{FutureExt, SinkExt, StreamExt};
use loach_common::{
    codec::TunnelCodec,
    crypto::Authenticator,
    protocol::{Handshake, Message, NONCE_LENGTH, PROTOCOL_VERSION, TargetAddr, signing_payload},
};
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
/// 尽力发送 Close 帧的超时时间，避免隧道背压时任务无法退出。
const CLOSE_SEND_TIMEOUT: Duration = Duration::from_secs(5);

/// 一条已握手的隧道连接。
pub struct Tunnel<T> {
    framed: Framed<T, TunnelCodec>,
    target: TargetAddr,
}

impl<T> Tunnel<T> {
    /// 本次会话的目标地址。
    pub fn target(&self) -> &TargetAddr {
        &self.target
    }

    /// 取出底层带帧连接，供流量转发层使用。
    pub fn into_inner(self) -> Framed<T, TunnelCodec> {
        self.framed
    }
}

impl<T> Tunnel<T>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    /// 在一条已建立的 stream 上发送握手帧。
    ///
    /// token 是对 `version || timestamp || nonce || target` 做 HMAC-SHA256
    /// 得到的签名，服务端会用相同密钥校验，并检查时间窗与 nonce 是否重放。
    pub async fn open(
        stream: T,
        target: TargetAddr,
        authenticator: &Authenticator,
    ) -> Result<Self> {
        let timestamp = unix_timestamp()?;
        let mut nonce = [0u8; NONCE_LENGTH];
        getrandom::fill(&mut nonce).context("failed to generate handshake nonce")?;
        let signed = signing_payload(PROTOCOL_VERSION, timestamp, &nonce, &target)
            .context("failed to build handshake signing payload")?;
        let token = authenticator.sign(&signed);

        let mut framed = Framed::new(stream, TunnelCodec::new());
        let handshake = Message::Handshake(Handshake::new(
            target.clone(),
            timestamp,
            nonce,
            Bytes::copy_from_slice(&token),
        ));
        debug!(%target, token_len = token.len(), timestamp, "发送握手帧");
        framed
            .send(handshake)
            .await
            .context("failed to send handshake")?;
        debug!(%target, "握手帧已发送");

        Ok(Self { framed, target })
    }

    /// 在本地流与隧道之间做双向转发。
    ///
    /// 本地流读到 EOF 时向服务端发送 [`Message::Close`]（半关闭）；
    /// 服务端发送 [`Message::Close`] 时关闭本地流的写方向。
    ///
    /// 两个方向通过 [`tokio::join!`] 并行运行：某一方向失败时不会直接丢弃
    /// 另一方向正在发送的帧，避免服务端读到半帧。
    pub async fn relay<S>(self, local: S) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let target = self.target;
        let started = std::time::Instant::now();
        let (mut tunnel_sink, mut tunnel_stream) = self.framed.split();
        let (mut local_read, mut local_write) = tokio::io::split(local);
        let cancel = CancellationToken::new();
        let cancel_local = cancel.clone();
        let cancel_tunnel = cancel.clone();
        debug!(%target, "开始本地流 <-> 隧道双向转发");

        let local_to_tunnel = async {
            let mut total = 0u64;
            let mut buffer = vec![0u8; RELAY_BUFFER_SIZE];
            let mut result = Ok(());
            loop {
                if cancel_local.is_cancelled() {
                    debug!(%target, bytes = total, "收到停止信号，结束本地流 -> 隧道转发");
                    break;
                }
                let read = tokio::select! {
                    _ = cancel_local.cancelled() => {
                        debug!(%target, bytes = total, "收到停止信号，结束本地流 -> 隧道转发");
                        break;
                    }
                    read = local_read.read(&mut buffer) => read,
                };

                match read {
                    Ok(0) => break,
                    Ok(read) => {
                        total += read as u64;
                        trace!(%target, len = read, total, "本地流 -> 隧道数据帧");
                        let frame = Message::Data(Bytes::copy_from_slice(&buffer[..read]));
                        if let Err(error) = tunnel_sink.send(frame).await {
                            result = Err(error).context("failed to send data through tunnel");
                            cancel.cancel();
                            break;
                        }
                    }
                    Err(error) => {
                        result = Err(error).context("failed to read from local stream");
                        cancel.cancel();
                        break;
                    }
                }
            }

            // 本地读结束后向服务端发送 Close，表示不会再发送数据。
            match timeout(CLOSE_SEND_TIMEOUT, tunnel_sink.send(Message::Close)).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => debug!(%target, %error, "发送 Close 帧失败"),
                Err(_) => debug!(%target, "发送 Close 帧超时"),
            }
            (result, total)
        };

        let tunnel_to_local = async {
            let mut total = 0u64;
            let mut result = Ok(());
            loop {
                if cancel_tunnel.is_cancelled() {
                    debug!(%target, bytes = total, "收到停止信号，结束隧道 -> 本地流转发");
                    break;
                }
                let next = tokio::select! {
                    _ = cancel_tunnel.cancelled() => {
                        debug!(%target, bytes = total, "收到停止信号，结束隧道 -> 本地流转发");
                        break;
                    }
                    next = tunnel_stream.next() => next,
                };

                let Some(frame) = next else {
                    debug!(%target, bytes = total, "隧道连接已关闭");
                    break;
                };

                match frame {
                    Ok(Message::Data(payload)) => {
                        total += payload.len() as u64;
                        trace!(%target, len = payload.len(), total, "隧道 -> 本地流数据帧");
                        if let Err(error) = local_write.write_all(&payload).await {
                            result = Err(error).context("failed to write to local stream");
                            cancel.cancel();
                            break;
                        }
                    }
                    Ok(Message::Close) => {
                        debug!(%target, bytes = total, "收到服务端 Close 帧，关闭本地写方向");
                        // netstack 的 AsyncWrite::shutdown 只有在整条 TCP 连接
                        // 进入 Closed（对端也发 FIN）后才返回 Ready；在这里
                        // 等待会一直挂到超时。只驱动一次以发出 FIN，然后让
                        // 读方向继续等待本地应用结束。
                        match local_write.shutdown().now_or_never() {
                            Some(Ok(())) => {}
                            Some(Err(error)) => debug!(%target, %error, "关闭本地写方向失败"),
                            None => debug!(%target, "已发起本地写方向关闭，等待对端结束"),
                        }
                        break;
                    }
                    Ok(Message::Handshake(_)) => {
                        result = Err(anyhow!(
                            "unexpected handshake frame after session was established"
                        ));
                        cancel.cancel();
                        break;
                    }
                    Err(error) => {
                        result = Err(error).context("failed to decode tunnel frame");
                        cancel.cancel();
                        break;
                    }
                }
            }
            (result, total)
        };

        let ((local_result, local_to_tunnel_bytes), (tunnel_result, tunnel_to_local_bytes)) =
            tokio::join!(local_to_tunnel, tunnel_to_local);

        local_result?;
        tunnel_result?;
        debug!(
            %target,
            local_to_tunnel = local_to_tunnel_bytes,
            tunnel_to_local = tunnel_to_local_bytes,
            elapsed = ?started.elapsed(),
            "本地流 <-> 隧道双向转发结束"
        );
        Ok(())
    }
}

/// 当前 Unix 时间（秒）。
fn unix_timestamp() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .context("system clock is before UNIX_EPOCH")
}

#[cfg(test)]
mod tests {
    use super::*;
    use loach_common::protocol::PROTOCOL_VERSION;
    use std::time::Duration;
    use tokio::time::timeout;

    #[tokio::test]
    async fn sends_valid_signed_handshake() {
        let (client_io, server_io) = tokio::io::duplex(1024);
        let target: TargetAddr = "example.com:443".parse().unwrap();
        let expected_target = target.clone();

        let server = tokio::spawn(async move {
            let mut framed = Framed::new(server_io, TunnelCodec::new());
            let handshake = match framed.next().await.unwrap().unwrap() {
                Message::Handshake(handshake) => handshake,
                other => panic!("expected handshake, got {other:?}"),
            };

            assert_eq!(handshake.version, PROTOCOL_VERSION);
            assert_eq!(handshake.target, expected_target);

            let authenticator = Authenticator::new("secret").unwrap();
            let signed = handshake.signing_payload().unwrap();
            assert!(authenticator.verify(&signed, &handshake.token));

            let now = unix_timestamp().unwrap();
            assert!(
                handshake.timestamp.abs_diff(now) < 5,
                "handshake timestamp should be fresh"
            );
        });

        let authenticator = Authenticator::new("secret").unwrap();
        let tunnel = Tunnel::open(client_io, target, &authenticator)
            .await
            .unwrap();
        assert_eq!(tunnel.target().to_string(), "example.com:443");

        server.await.unwrap();
    }

    /// 模拟 netstack 的流：读到 EOF，但 shutdown 要等到对端也关闭才完成。
    struct PendingShutdown;

    impl AsyncRead for PendingShutdown {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for PendingShutdown {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    #[tokio::test]
    async fn does_not_wait_for_local_shutdown_to_complete() {
        let (tunnel_peer, tunnel_end) = tokio::io::duplex(8 * 1024);
        let tunnel = Tunnel {
            framed: Framed::new(tunnel_end, TunnelCodec::new()),
            target: "example.com:80".parse().unwrap(),
        };

        let server = tokio::spawn(async move {
            let mut framed = Framed::new(tunnel_peer, TunnelCodec::new());
            framed.send(Message::Close).await.unwrap();
            while let Some(frame) = framed.next().await {
                if matches!(frame.unwrap(), Message::Close) {
                    break;
                }
            }
        });

        // 旧实现会等待 shutdown 最长 5 秒；这里应在几百毫秒内结束。
        timeout(Duration::from_millis(500), tunnel.relay(PendingShutdown))
            .await
            .expect("relay must not wait for the local shutdown to complete")
            .unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn relays_data_in_both_directions_until_close() {
        let (tunnel_peer, tunnel_end) = tokio::io::duplex(8 * 1024);
        let tunnel = Tunnel {
            framed: Framed::new(tunnel_end, TunnelCodec::new()),
            target: "example.com:80".parse().unwrap(),
        };

        let (local_end, app_end) = tokio::io::duplex(8 * 1024);

        let server = tokio::spawn(async move {
            let mut framed = Framed::new(tunnel_peer, TunnelCodec::new());
            let mut received = Vec::new();
            loop {
                match framed.next().await.unwrap().unwrap() {
                    Message::Data(payload) => {
                        received.extend_from_slice(&payload);
                        framed.send(Message::Data(payload)).await.unwrap();
                    }
                    Message::Close => {
                        framed.send(Message::Close).await.unwrap();
                        break;
                    }
                    other => panic!("unexpected frame: {other:?}"),
                }
            }
            received
        });

        let app = tokio::spawn(async move {
            let mut app_end = app_end;
            app_end.write_all(b"ping").await.unwrap();
            app_end.shutdown().await.unwrap();

            let mut received = Vec::new();
            app_end.read_to_end(&mut received).await.unwrap();
            received
        });

        timeout(Duration::from_secs(5), tunnel.relay(local_end))
            .await
            .expect("relay timed out")
            .unwrap();

        assert_eq!(app.await.unwrap(), b"ping");
        assert_eq!(server.await.unwrap(), b"ping");
    }
}
