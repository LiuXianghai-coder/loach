//! 与 Server 建立隧道连接、完成握手，并在本地流与隧道之间双向转发。

use anyhow::{Context, Result, bail};
use bytes::{Bytes, BytesMut};
use futures_util::{SinkExt, StreamExt};
use loach_common::{
    codec::TunnelCodec,
    crypto::Authenticator,
    protocol::{Handshake, Message, TargetAddr},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
};
use tokio_util::codec::Framed;
use tracing::{debug, trace};

const RELAY_BUFFER_SIZE: usize = 16 * 1024;

/// 一条已握手的隧道连接。
pub struct Tunnel<T> {
    framed: Framed<T, TunnelCodec>,
    target: TargetAddr,
}

impl Tunnel<TcpStream> {
    /// 连接服务端并发送握手帧。
    ///
    /// token 是对目标地址做 HMAC-SHA256 得到的签名，服务端会用相同密钥校验。
    pub async fn connect(
        server_addr: &str,
        target: TargetAddr,
        authenticator: &Authenticator,
    ) -> Result<Self> {
        let mut signed = BytesMut::new();
        target
            .encode(&mut signed)
            .context("failed to encode target address")?;
        let token = authenticator.sign(&signed);

        debug!(%server_addr, target = %target, "正在连接服务端");
        let stream = TcpStream::connect(server_addr)
            .await
            .with_context(|| format!("failed to connect to server `{server_addr}`"))?;
        stream
            .set_nodelay(true)
            .context("failed to set TCP_NODELAY")?;
        debug!(%server_addr, target = %target, "服务端 TCP 连接已建立");

        let mut framed = Framed::new(stream, TunnelCodec::new());
        let handshake = Message::Handshake(Handshake::new(
            target.clone(),
            Bytes::copy_from_slice(&token),
        ));
        debug!(target = %target, token_len = token.len(), "发送握手帧");
        framed
            .send(handshake)
            .await
            .context("failed to send handshake")?;
        debug!(target = %target, "握手帧已发送");

        Ok(Self { framed, target })
    }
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
    /// 在本地流与隧道之间做双向转发。
    ///
    /// 本地流读到 EOF 时向服务端发送 [`Message::Close`]（半关闭）；
    /// 服务端发送 [`Message::Close`] 时关闭本地流的写方向。
    pub async fn relay<S>(self, local: S) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let target = self.target;
        let (mut tunnel_sink, mut tunnel_stream) = self.framed.split();
        let (mut local_read, mut local_write) = tokio::io::split(local);
        debug!(%target, "开始本地流 <-> 隧道双向转发");

        let local_to_tunnel = async {
            let mut total = 0u64;
            let mut buffer = vec![0u8; RELAY_BUFFER_SIZE];
            loop {
                let read = local_read
                    .read(&mut buffer)
                    .await
                    .context("failed to read from local stream")?;
                if read == 0 {
                    break;
                }
                total += read as u64;
                trace!(%target, len = read, total, "本地流 -> 隧道数据帧");
                tunnel_sink
                    .send(Message::Data(Bytes::copy_from_slice(&buffer[..read])))
                    .await
                    .context("failed to send data through tunnel")?;
            }
            debug!(%target, bytes = total, "本地流读取结束，发送 Close 帧");
            tunnel_sink
                .send(Message::Close)
                .await
                .context("failed to send close frame")?;
            Ok::<u64, anyhow::Error>(total)
        };

        let tunnel_to_local = async {
            let mut total = 0u64;
            loop {
                let Some(frame) = tunnel_stream.next().await else {
                    debug!(%target, bytes = total, "隧道连接已关闭");
                    break;
                };
                match frame.context("failed to decode tunnel frame")? {
                    Message::Data(payload) => {
                        total += payload.len() as u64;
                        trace!(%target, len = payload.len(), total, "隧道 -> 本地流数据帧");
                        local_write
                            .write_all(&payload)
                            .await
                            .context("failed to write to local stream")?;
                    }
                    Message::Close => {
                        debug!(%target, bytes = total, "收到服务端 Close 帧，关闭本地写方向");
                        local_write
                            .shutdown()
                            .await
                            .context("failed to shut down local writer")?;
                        break;
                    }
                    Message::Handshake(_) => {
                        bail!("unexpected handshake frame after session was established")
                    }
                }
            }
            Ok::<u64, anyhow::Error>(total)
        };

        let (local_to_tunnel_bytes, tunnel_to_local_bytes) =
            tokio::try_join!(local_to_tunnel, tunnel_to_local)?;
        debug!(
            %target,
            local_to_tunnel = local_to_tunnel_bytes,
            tunnel_to_local = tunnel_to_local_bytes,
            "本地流 <-> 隧道双向转发结束"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use loach_common::protocol::PROTOCOL_VERSION;
    use std::time::Duration;
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    #[tokio::test]
    async fn sends_valid_signed_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let target: TargetAddr = "example.com:443".parse().unwrap();
        let expected_target = target.clone();

        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut framed = Framed::new(socket, TunnelCodec::new());
            let handshake = match framed.next().await.unwrap().unwrap() {
                Message::Handshake(handshake) => handshake,
                other => panic!("expected handshake, got {other:?}"),
            };

            assert_eq!(handshake.version, PROTOCOL_VERSION);
            assert_eq!(handshake.target, expected_target);

            let authenticator = Authenticator::new("secret").unwrap();
            let mut signed = BytesMut::new();
            handshake.target.encode(&mut signed).unwrap();
            assert!(authenticator.verify(&signed, &handshake.token));
        });

        let authenticator = Authenticator::new("secret").unwrap();
        let tunnel = Tunnel::connect(&server_addr.to_string(), target, &authenticator)
            .await
            .unwrap();
        assert_eq!(tunnel.target().to_string(), "example.com:443");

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
