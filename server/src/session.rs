//! 会话建立：校验握手 token，并向真实目标发起 TCP 连接。

use std::time::Duration;

use anyhow::{Context, Result, bail};
use bytes::BytesMut;
use loach_common::{
    crypto::Authenticator,
    protocol::{Handshake, PROTOCOL_VERSION, TargetAddr},
};
use tokio::{net::TcpStream, time::timeout};
use tracing::debug;

/// 校验握手 token 是否是使用共享密钥对目标地址签名得到的。
pub fn verify_handshake(handshake: &Handshake, authenticator: &Authenticator) -> bool {
    let mut signed = BytesMut::new();
    if handshake.target.encode(&mut signed).is_err() {
        return false;
    }
    authenticator.verify(&signed, &handshake.token)
}

/// 校验握手版本与 token。
pub fn authenticate(handshake: &Handshake, authenticator: &Authenticator) -> Result<()> {
    debug!(
        target = %handshake.target,
        version = handshake.version,
        token_len = handshake.token.len(),
        "开始校验握手"
    );
    if handshake.version != PROTOCOL_VERSION {
        debug!(
            target = %handshake.target,
            version = handshake.version,
            "握手协议版本不匹配"
        );
        bail!("unsupported protocol version: {}", handshake.version);
    }
    if !verify_handshake(handshake, authenticator) {
        debug!(target = %handshake.target, "握手 token 校验失败");
        bail!("handshake authentication failed for {}", handshake.target);
    }
    debug!(target = %handshake.target, "握手校验通过");
    Ok(())
}

/// 向 TCP 目标发起连接。
pub async fn connect_target(target: &TargetAddr, connect_timeout: Duration) -> Result<TcpStream> {
    let target = target.to_string();
    debug!(
        %target,
        timeout_secs = connect_timeout.as_secs(),
        "连接目标主机"
    );
    let stream = timeout(connect_timeout, TcpStream::connect(&target))
        .await
        .with_context(|| format!("timed out connecting to {target}"))?
        .with_context(|| format!("failed to connect to {target}"))?;
    stream
        .set_nodelay(true)
        .context("failed to set TCP_NODELAY")?;
    debug!(%target, local = ?stream.local_addr().ok(), "目标主机连接成功");
    Ok(stream)
}

/// 校验握手并向真实目标发起 TCP 连接。
pub async fn open_upstream(
    handshake: &Handshake,
    authenticator: &Authenticator,
    connect_timeout: Duration,
) -> Result<TcpStream> {
    authenticate(handshake, authenticator)?;
    connect_target(&handshake.target, connect_timeout).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use loach_common::protocol::TargetAddr;
    use tokio::net::TcpListener;

    fn signed_handshake(target: TargetAddr, authenticator: &Authenticator) -> Handshake {
        let mut signed = BytesMut::new();
        target.encode(&mut signed).unwrap();
        let token = authenticator.sign(&signed);
        Handshake::new(target, Bytes::copy_from_slice(&token))
    }

    #[test]
    fn verify_accepts_signed_target() {
        let authenticator = Authenticator::new("secret").unwrap();
        let handshake = signed_handshake("example.com:443".parse().unwrap(), &authenticator);
        assert!(verify_handshake(&handshake, &authenticator));
    }

    #[test]
    fn verify_rejects_tampered_target() {
        let authenticator = Authenticator::new("secret").unwrap();
        let mut handshake = signed_handshake("example.com:80".parse().unwrap(), &authenticator);
        handshake.target = "example.com:443".parse().unwrap();
        assert!(!verify_handshake(&handshake, &authenticator));
    }

    #[test]
    fn verify_rejects_token_from_other_secret() {
        let client = Authenticator::new("client-secret").unwrap();
        let server = Authenticator::new("server-secret").unwrap();
        let handshake = signed_handshake("example.com:443".parse().unwrap(), &client);
        assert!(!verify_handshake(&handshake, &server));
    }

    #[tokio::test]
    async fn open_upstream_connects_to_target() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            listener.accept().await.unwrap();
        });

        let authenticator = Authenticator::new("secret").unwrap();
        let handshake = signed_handshake(TargetAddr::from(target_addr), &authenticator);

        let stream = open_upstream(&handshake, &authenticator, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), target_addr);

        accept.await.unwrap();
    }

    #[tokio::test]
    async fn open_upstream_rejects_invalid_token() {
        let authenticator = Authenticator::new("secret").unwrap();
        let mut handshake = signed_handshake("example.com:443".parse().unwrap(), &authenticator);
        handshake.token = Bytes::from_static(b"invalid-token");

        let error = open_upstream(&handshake, &authenticator, Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("authentication failed"));
    }
}
