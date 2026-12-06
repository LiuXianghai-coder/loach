//! 会话建立：校验握手 token、时间戳与 nonce，并向真实目标发起 TCP 连接。

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use loach_common::{
    crypto::Authenticator,
    protocol::{Handshake, Nonce, PROTOCOL_VERSION, TargetAddr},
};
use tokio::{net::TcpStream, time::timeout};
use tracing::debug;

/// 握手重放缓存：记录时间窗内已经使用过的 nonce。
///
/// 只有通过 HMAC 校验的握手才会写入缓存，避免未认证流量污染缓存。
pub struct ReplayGuard {
    window: Duration,
    max_entries: usize,
    seen: Mutex<HashMap<Nonce, Instant>>,
}

impl ReplayGuard {
    /// 使用允许的时钟偏移窗口与缓存上限创建重放缓存。
    pub fn new(window: Duration, max_entries: usize) -> Self {
        Self {
            window,
            max_entries: max_entries.max(1),
            seen: Mutex::new(HashMap::new()),
        }
    }

    /// 允许的时钟偏移窗口（双向）。
    pub fn window(&self) -> Duration {
        self.window
    }

    /// 记录 `nonce` 并返回 `true`；如果它在时间窗内已经出现过，返回 `false`。
    pub fn check_and_insert(&self, nonce: Nonce, now: Instant) -> bool {
        // 时间戳允许双向偏移：一个 timestamp = now + window 的握手，最晚到
        // now + 2 * window 仍可能通过时间窗检查，因此缓存要保留这么久。
        let expires = now + self.window.saturating_mul(2);
        let mut seen = self.seen.lock().expect("replay cache mutex poisoned");

        if let Some(&previous) = seen.get(&nonce) {
            if previous > now {
                return false;
            }
            seen.remove(&nonce);
        }

        if seen.len() >= self.max_entries {
            seen.retain(|_, expires| *expires > now);
            if seen.len() >= self.max_entries {
                // 缓存已满且没有可清理的条目：宁可拒绝新握手，也不让内存
                // 无界增长。
                return false;
            }
        }

        seen.insert(nonce, expires);
        true
    }
}

/// 校验握手 token 是否是使用共享密钥对完整签名原文（版本、时间戳、nonce、
/// 目标地址）计算得到的签名。
pub fn verify_handshake(handshake: &Handshake, authenticator: &Authenticator) -> bool {
    match handshake.signing_payload() {
        Ok(payload) => authenticator.verify(&payload, &handshake.token),
        Err(_) => false,
    }
}

/// 校验握手版本、时间戳、token，并拒绝重放的 nonce。
pub fn authenticate(
    handshake: &Handshake,
    authenticator: &Authenticator,
    replay: &ReplayGuard,
) -> Result<()> {
    let now_secs = unix_timestamp()?;
    authenticate_at(handshake, authenticator, replay, now_secs, Instant::now())
}

/// 使用调用方提供的时间校验握手，便于测试时间窗与重放逻辑。
pub fn authenticate_at(
    handshake: &Handshake,
    authenticator: &Authenticator,
    replay: &ReplayGuard,
    now_secs: u64,
    now: Instant,
) -> Result<()> {
    debug!(
        target = %handshake.target,
        version = handshake.version,
        timestamp = handshake.timestamp,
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

    let window_secs = replay.window().as_secs();
    let skew = now_secs.abs_diff(handshake.timestamp);
    if skew > window_secs {
        debug!(
            target = %handshake.target,
            skew_secs = skew,
            window_secs,
            "握手时间戳超出允许窗口"
        );
        bail!(
            "stale handshake for {}: clock skew {skew}s exceeds {window_secs}s",
            handshake.target
        );
    }

    if !verify_handshake(handshake, authenticator) {
        debug!(target = %handshake.target, "握手 token 校验失败");
        bail!("handshake authentication failed for {}", handshake.target);
    }

    if !replay.check_and_insert(handshake.nonce, now) {
        debug!(target = %handshake.target, "握手 nonce 在时间窗内重复，判定为重放");
        bail!("replayed handshake for {}", handshake.target);
    }

    debug!(target = %handshake.target, "握手校验通过");
    Ok(())
}

fn unix_timestamp() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .context("system clock is before UNIX_EPOCH")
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

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use loach_common::protocol::{NONCE_LENGTH, signing_payload};
    use tokio::net::TcpListener;

    const WINDOW: Duration = Duration::from_secs(60);
    const NOW: u64 = 1_700_000_000;

    fn guard() -> ReplayGuard {
        ReplayGuard::new(WINDOW, 1024)
    }

    fn signed_handshake_with(
        target: TargetAddr,
        timestamp: u64,
        nonce: Nonce,
        authenticator: &Authenticator,
    ) -> Handshake {
        let payload = signing_payload(PROTOCOL_VERSION, timestamp, &nonce, &target).unwrap();
        let token = authenticator.sign(&payload);
        Handshake::new(target, timestamp, nonce, Bytes::copy_from_slice(&token))
    }

    fn signed_handshake(target: TargetAddr, authenticator: &Authenticator) -> Handshake {
        signed_handshake_with(target, NOW, [9u8; NONCE_LENGTH], authenticator)
    }

    fn authenticate_now(
        handshake: &Handshake,
        authenticator: &Authenticator,
        replay: &ReplayGuard,
    ) -> Result<()> {
        authenticate_at(handshake, authenticator, replay, NOW, Instant::now())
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
    fn verify_rejects_tampered_timestamp_or_nonce() {
        let authenticator = Authenticator::new("secret").unwrap();
        let handshake = signed_handshake("example.com:443".parse().unwrap(), &authenticator);

        let mut tampered = handshake.clone();
        tampered.timestamp += 1;
        assert!(!verify_handshake(&tampered, &authenticator));

        let mut tampered = handshake;
        tampered.nonce[0] ^= 0xFF;
        assert!(!verify_handshake(&tampered, &authenticator));
    }

    #[test]
    fn verify_rejects_token_from_other_secret() {
        let client = Authenticator::new("client-secret").unwrap();
        let server = Authenticator::new("server-secret").unwrap();
        let handshake = signed_handshake("example.com:443".parse().unwrap(), &client);
        assert!(!verify_handshake(&handshake, &server));
    }

    #[test]
    fn authenticate_accepts_fresh_handshake() {
        let authenticator = Authenticator::new("secret").unwrap();
        let handshake = signed_handshake("example.com:443".parse().unwrap(), &authenticator);
        authenticate_now(&handshake, &authenticator, &guard()).unwrap();
    }

    #[test]
    fn authenticate_rejects_timestamps_outside_window() {
        let authenticator = Authenticator::new("secret").unwrap();
        let window_secs = WINDOW.as_secs();

        for (timestamp, accepted) in [
            (NOW - window_secs, true),
            (NOW + window_secs, true),
            (NOW - window_secs - 1, false),
            (NOW + window_secs + 1, false),
        ] {
            let handshake = signed_handshake_with(
                "example.com:443".parse().unwrap(),
                timestamp,
                [1u8; NONCE_LENGTH],
                &authenticator,
            );
            let result = authenticate_now(&handshake, &authenticator, &guard());
            assert_eq!(
                result.is_ok(),
                accepted,
                "timestamp {timestamp} relative to {NOW} should be accepted={accepted}: {result:?}"
            );
        }
    }

    #[test]
    fn authenticate_rejects_replayed_nonce() {
        let authenticator = Authenticator::new("secret").unwrap();
        let replay = guard();
        let handshake = signed_handshake("example.com:443".parse().unwrap(), &authenticator);

        authenticate_now(&handshake, &authenticator, &replay).unwrap();
        let error = authenticate_now(&handshake, &authenticator, &replay).unwrap_err();
        assert!(error.to_string().contains("replayed handshake"));
    }

    #[test]
    fn replay_cache_expires_nonces_after_window() {
        let replay = guard();
        let now = Instant::now();
        let nonce = [5u8; NONCE_LENGTH];

        assert!(replay.check_and_insert(nonce, now));
        assert!(!replay.check_and_insert(nonce, now + Duration::from_secs(1)));
        assert!(replay.check_and_insert(
            nonce,
            now + WINDOW.saturating_mul(2) + Duration::from_secs(1)
        ));
    }

    #[test]
    fn replay_cache_fails_closed_when_full() {
        let replay = ReplayGuard::new(WINDOW, 1);
        let now = Instant::now();

        assert!(replay.check_and_insert([1u8; NONCE_LENGTH], now));
        assert!(!replay.check_and_insert([2u8; NONCE_LENGTH], now));
        // 过期条目可以被清理出新空间。
        assert!(replay.check_and_insert(
            [3u8; NONCE_LENGTH],
            now + WINDOW.saturating_mul(2) + Duration::from_secs(1)
        ));
    }

    #[tokio::test]
    async fn authenticated_session_connects_to_target() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            listener.accept().await.unwrap();
        });

        let authenticator = Authenticator::new("secret").unwrap();
        let handshake = signed_handshake(TargetAddr::from(target_addr), &authenticator);

        authenticate_now(&handshake, &authenticator, &guard()).unwrap();
        let stream = connect_target(&handshake.target, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), target_addr);

        accept.await.unwrap();
    }

    #[test]
    fn authenticate_rejects_invalid_token() {
        let authenticator = Authenticator::new("secret").unwrap();
        let mut handshake = signed_handshake("example.com:443".parse().unwrap(), &authenticator);
        handshake.token = Bytes::from_static(b"invalid-token");

        let error = authenticate_now(&handshake, &authenticator, &guard()).unwrap_err();
        assert!(error.to_string().contains("authentication failed"));
    }
}
