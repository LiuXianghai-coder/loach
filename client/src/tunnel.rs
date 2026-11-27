//! 与 Server 建立隧道连接并完成握手。
//!
//! 完整的本地流量双向转发（把 TUN/TProxy 拦截到的流接入隧道）
//! 将在流量拦截层实现后补齐，见 `interceptor` 模块。

use anyhow::{Context, Result};
use bytes::{Bytes, BytesMut};
use futures_util::SinkExt;
use loach_common::{
    codec::TunnelCodec,
    crypto::Authenticator,
    protocol::{Handshake, Message, TargetAddr},
};
use tokio::net::TcpStream;
use tokio_util::codec::Framed;

/// 一条已握手的隧道连接。
#[derive(Debug)]
pub struct Tunnel {
    framed: Framed<TcpStream, TunnelCodec>,
    target: TargetAddr,
}

impl Tunnel {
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

        let stream = TcpStream::connect(server_addr)
            .await
            .with_context(|| format!("failed to connect to server `{server_addr}`"))?;
        stream
            .set_nodelay(true)
            .context("failed to set TCP_NODELAY")?;

        let mut framed = Framed::new(stream, TunnelCodec::new());
        let handshake = Message::Handshake(Handshake::new(
            target.clone(),
            Bytes::copy_from_slice(&token),
        ));
        framed
            .send(handshake)
            .await
            .context("failed to send handshake")?;

        Ok(Self { framed, target })
    }

    /// 本次会话的目标地址。
    pub fn target(&self) -> &TargetAddr {
        &self.target
    }

    /// 取出底层带帧连接，供流量转发层使用。
    pub fn into_inner(self) -> Framed<TcpStream, TunnelCodec> {
        self.framed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt;
    use loach_common::protocol::PROTOCOL_VERSION;
    use tokio::net::TcpListener;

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
}
