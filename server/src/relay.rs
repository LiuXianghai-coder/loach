//! 双向全双工转发：在隧道帧与真实 TCP 流之间搬运数据。

use std::{sync::Arc, time::Duration};

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use loach_common::{codec::TunnelCodec, protocol::Message};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::Notify,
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
///
/// `idle_timeout` 是**整条会话**的空闲时间：任一方向收到数据都会重置计时器。
/// 不能按方向单独计时——纯下载或纯上传时另一方向可能长时间没有数据，但会话
/// 依然活跃。
pub async fn relay<T, U>(
    tunnel: Framed<T, TunnelCodec>,
    upstream: U,
    idle_timeout: Duration,
) -> Result<RelayStats>
where
    T: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    relay_with_prefetch(tunnel, upstream, idle_timeout, None).await
}

/// 与 [`relay`] 相同，但可以先处理一帧在建立目标连接期间已经收到的隧道帧。
///
/// 客户端会在握手后立即开始发送数据，而服务端可能还在连接目标主机。
/// [`handle_stream`](crate) 在等待连接时缓存了第一帧，这里先把它交给转发
/// 逻辑（可能是数据，也可能是半关闭 Close），避免丢数据或重复发送。
pub async fn relay_with_prefetch<T, U>(
    tunnel: Framed<T, TunnelCodec>,
    upstream: U,
    idle_timeout: Duration,
    prefetched: Option<Message>,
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
    // 会话级空闲计时器：任一方向收到数据都会通过 `activity` 重置。
    let activity = Arc::new(Notify::new());
    let idle_cancel = cancel.clone();
    let idle_activity = Arc::clone(&activity);

    let client_to_upstream = async {
        let mut total = 0u64;
        let mut result = Ok(());
        let mut prefetched = prefetched;
        loop {
            let next = if let Some(frame) = prefetched.take() {
                Some(Ok(frame))
            } else {
                tokio::select! {
                    _ = cancel_reader.cancelled() => {
                        debug!(bytes = total, "收到停止信号，结束隧道 -> 目标转发");
                        break;
                    }
                    next = tunnel_stream.next() => next,
                }
            };

            let Some(frame) = next else {
                debug!(bytes = total, "隧道连接已结束");
                break;
            };

            match frame {
                Ok(Message::Data(payload)) => {
                    // 收到客户端数据：重置整条会话的空闲计时器。
                    activity.notify_one();
                    total += payload.len() as u64;
                    trace!(len = payload.len(), total, "隧道 -> 目标数据帧");
                    let written = tokio::select! {
                        _ = cancel_reader.cancelled() => break,
                        written = upstream_write.write_all(&payload) => written,
                    };
                    if let Err(error) = written {
                        result = Err(error).context("failed to write to upstream");
                        cancel.cancel();
                        break;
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
            let read = tokio::select! {
                _ = cancel_writer.cancelled() => {
                    debug!(bytes = total, "收到停止信号，结束目标 -> 隧道转发");
                    break;
                }
                read = upstream_read.read(&mut buffer) => read,
            };

            let read = match read {
                Ok(read) => read,
                Err(error) => {
                    result = Err(error).context("failed to read from upstream");
                    cancel.cancel();
                    break;
                }
            };
            if read == 0 {
                debug!(bytes = total, "目标主机读到 EOF，发送 Close 帧");
                break;
            }
            // 收到目标数据：重置整条会话的空闲计时器。
            activity.notify_one();
            total += read as u64;
            trace!(len = read, total, "目标 -> 隧道数据帧");

            let frame = Message::Data(Bytes::copy_from_slice(&buffer[..read]));
            let sent = tokio::select! {
                _ = cancel_writer.cancelled() => break,
                sent = tunnel_sink.send(frame) => sent,
            };
            if let Err(error) = sent {
                result = Err(error).context("failed to send data through tunnel");
                cancel.cancel();
                break;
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

    let idle_watchdog = async {
        loop {
            tokio::select! {
                _ = tokio::time::sleep(idle_timeout) => {
                    idle_cancel.cancel();
                    break;
                }
                _ = idle_activity.notified() => {}
            }
        }
    };

    let mut directions = Box::pin(async { tokio::join!(client_to_upstream, upstream_to_client) });
    let mut completed = None;
    let timed_out = tokio::select! {
        // 会话自然结束时优先返回成功，避免与空闲计时器同时就绪时误报超时。
        biased;
        result = &mut directions => {
            completed = Some(result);
            false
        }
        _ = idle_watchdog => true,
    };
    let ((client_result, client_to_upstream), (upstream_result, upstream_to_client)) =
        match completed {
            Some(pair) => pair,
            None => directions.await,
        };

    if timed_out {
        return Err(anyhow!("session idle for {idle_timeout:?}"));
    }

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
    async fn writes_prefetched_data_before_tunnel_frames() {
        let (tunnel_server_side, tunnel_client_side) = tokio::io::duplex(8 * 1024);
        let (upstream_proxy_side, mut upstream_target_side) = tokio::io::duplex(8 * 1024);

        let client = tokio::spawn(async move {
            let mut framed = Framed::new(tunnel_client_side, TunnelCodec::new());
            framed
                .send(Message::Data(Bytes::from_static(b"later")))
                .await
                .unwrap();
            framed.send(Message::Close).await.unwrap();
            while let Some(frame) = framed.next().await {
                if matches!(frame.unwrap(), Message::Close) {
                    break;
                }
            }
        });

        let target = tokio::spawn(async move {
            let mut received = Vec::new();
            let mut buffer = [0u8; 16];
            while received.len() < 10 {
                let read = upstream_target_side.read(&mut buffer).await.unwrap();
                if read == 0 {
                    break;
                }
                received.extend_from_slice(&buffer[..read]);
            }
            received
        });

        let stats = timeout(
            Duration::from_secs(5),
            relay_with_prefetch(
                Framed::new(tunnel_server_side, TunnelCodec::new()),
                upstream_proxy_side,
                Duration::from_secs(5),
                Some(Message::Data(Bytes::from_static(b"early"))),
            ),
        )
        .await
        .expect("relay timed out")
        .unwrap();

        assert_eq!(stats.client_to_upstream, 10);
        assert_eq!(target.await.unwrap(), b"earlylater");
        client.await.unwrap();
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

    /// 纯下载（只有目标 -> 客户端方向有数据）时，不能因为客户端长时间不发送
    /// 数据而中断会话。
    #[tokio::test]
    async fn keeps_session_alive_during_download_only_traffic() {
        const CHUNKS: usize = 15;
        const CHUNK: &[u8] = &[0x5a; 100];

        let (tunnel_server_side, tunnel_client_side) = tokio::io::duplex(16 * 1024);
        let (upstream_proxy_side, mut upstream_target_side) = tokio::io::duplex(16 * 1024);

        let target = tokio::spawn(async move {
            for _ in 0..CHUNKS {
                upstream_target_side.write_all(CHUNK).await.unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            upstream_target_side.shutdown().await.unwrap();
        });

        let client = tokio::spawn(async move {
            let mut framed = Framed::new(tunnel_client_side, TunnelCodec::new());
            let mut received = 0usize;
            while let Some(frame) = framed.next().await {
                match frame.unwrap() {
                    Message::Data(payload) => received += payload.len(),
                    Message::Close => break,
                    other => panic!("unexpected frame: {other:?}"),
                }
            }
            received
        });

        // 各块间隔 50ms，总时长约 750ms，大于 500ms 的空闲超时。
        let stats = timeout(
            Duration::from_secs(5),
            relay(
                Framed::new(tunnel_server_side, TunnelCodec::new()),
                upstream_proxy_side,
                Duration::from_millis(500),
            ),
        )
        .await
        .expect("relay timed out")
        .expect("download-only session must not hit the idle timeout");

        assert_eq!(stats.upstream_to_client, (CHUNKS * CHUNK.len()) as u64);
        assert_eq!(client.await.unwrap(), CHUNKS * CHUNK.len());
        target.await.unwrap();
    }

    /// 纯上传（只有客户端 -> 目标方向有数据）时同样不能按方向判定空闲。
    #[tokio::test]
    async fn keeps_session_alive_during_upload_only_traffic() {
        const CHUNKS: usize = 15;
        const CHUNK: &[u8] = &[0xa5; 100];

        let (tunnel_server_side, tunnel_client_side) = tokio::io::duplex(16 * 1024);
        let (upstream_proxy_side, mut upstream_target_side) = tokio::io::duplex(16 * 1024);

        let target = tokio::spawn(async move {
            let mut received = 0usize;
            let mut buffer = [0u8; 1024];
            while let Ok(read) = upstream_target_side.read(&mut buffer).await {
                if read == 0 {
                    break;
                }
                received += read;
                if received >= CHUNKS * CHUNK.len() {
                    // 读完后关闭写方向，让 relay 的读方向看到 EOF。
                    upstream_target_side.shutdown().await.unwrap();
                }
            }
            received
        });

        let client = tokio::spawn(async move {
            let mut framed = Framed::new(tunnel_client_side, TunnelCodec::new());
            for _ in 0..CHUNKS {
                framed
                    .send(Message::Data(Bytes::from_static(CHUNK)))
                    .await
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            framed.send(Message::Close).await.unwrap();

            while let Some(frame) = framed.next().await {
                match frame.unwrap() {
                    Message::Data(_) => {}
                    Message::Close => break,
                    other => panic!("unexpected frame: {other:?}"),
                }
            }
        });

        let stats = timeout(
            Duration::from_secs(5),
            relay(
                Framed::new(tunnel_server_side, TunnelCodec::new()),
                upstream_proxy_side,
                Duration::from_millis(500),
            ),
        )
        .await
        .expect("relay timed out")
        .expect("upload-only session must not hit the idle timeout");

        assert_eq!(stats.client_to_upstream, (CHUNKS * CHUNK.len()) as u64);
        assert_eq!(target.await.unwrap(), CHUNKS * CHUNK.len());
        client.await.unwrap();
    }

    /// 两个方向都没有数据时才按空闲超时关闭。
    #[tokio::test]
    async fn closes_session_when_both_directions_are_idle() {
        let (tunnel_server_side, _tunnel_client_side) = tokio::io::duplex(8 * 1024);
        let (upstream_proxy_side, _upstream_target_side) = tokio::io::duplex(8 * 1024);

        let error = timeout(
            Duration::from_secs(2),
            relay(
                Framed::new(tunnel_server_side, TunnelCodec::new()),
                upstream_proxy_side,
                Duration::from_millis(100),
            ),
        )
        .await
        .expect("relay should stop after the idle timeout")
        .expect_err("an idle session should return an error");

        assert!(
            error.to_string().contains("idle"),
            "unexpected error: {error}"
        );
    }
}
