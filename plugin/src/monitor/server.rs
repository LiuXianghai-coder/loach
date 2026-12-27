//! 服务端 Monitor 探测会话处理。

use std::{
    sync::OnceLock,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use loach_common::{codec::TunnelCodec, protocol::Message};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::timeout,
};
use tokio_util::codec::Framed;
use tracing::debug;

use super::protocol::{
    MAX_PROBE_BYTES, OP_DOWNLOAD, OP_INFO, OP_PING, OP_UPLOAD, PROBE_CHUNK_SIZE, info_response,
    parse_size_payload, size_payload,
};

/// 监控会话空闲超时时间。
const MONITOR_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// 服务端处理 Monitor 会话的进程启动时间（首次处理探测时初始化）。
static PROCESS_START: OnceLock<Instant> = OnceLock::new();

/// 标记服务端插件已启动；用于统计 `Info` 中的 uptime。
pub fn mark_started() {
    let _ = PROCESS_START.get_or_init(Instant::now);
}

/// 处理一条 Monitor 探测会话，直到客户端关闭或空闲超时。
pub async fn handle<T>(mut framed: Framed<T, TunnelCodec>) -> Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let started = *PROCESS_START.get_or_init(Instant::now);
    loop {
        let frame = match timeout(MONITOR_IDLE_TIMEOUT, framed.next()).await {
            Err(_) => return Ok(()),
            Ok(None) => return Ok(()),
            Ok(Some(Err(error))) => return Err(error).context("failed to decode monitor frame"),
            Ok(Some(Ok(frame))) => frame,
        };
        match frame {
            Message::Close => {
                let _ = framed.send(Message::Close).await;
                return Ok(());
            }
            Message::Data(payload) => handle_data(&mut framed, payload, started).await?,
            other => bail!("unexpected monitor frame: {other:?}"),
        }
    }
}

async fn handle_data<T>(
    framed: &mut Framed<T, TunnelCodec>,
    payload: Bytes,
    started: Instant,
) -> Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let Some(&op) = payload.first() else {
        bail!("empty monitor payload");
    };
    match op {
        OP_PING => {
            framed
                .send(Message::Data(payload))
                .await
                .context("failed to echo monitor ping")?;
        }
        OP_UPLOAD => {
            let total = parse_size_payload(&payload, OP_UPLOAD)
                .context("invalid monitor upload request")?;
            if total > MAX_PROBE_BYTES {
                bail!("monitor upload size {total} exceeds limit {MAX_PROBE_BYTES}");
            }
            let mut received = 0u64;
            while received < total {
                let frame = timeout(MONITOR_IDLE_TIMEOUT, framed.next())
                    .await
                    .context("timed out waiting for monitor upload data")?
                    .context("monitor stream closed before upload completed")?
                    .context("failed to decode monitor upload frame")?;
                match frame {
                    Message::Data(data) => received += data.len() as u64,
                    Message::Close => return Ok(()),
                    other => bail!("unexpected monitor upload frame: {other:?}"),
                }
            }
            debug!(total, received, "monitor upload 完成");
            framed
                .send(Message::Data(size_payload(OP_UPLOAD, received)))
                .await
                .context("failed to send monitor upload ack")?;
        }
        OP_DOWNLOAD => {
            let total = parse_size_payload(&payload, OP_DOWNLOAD)
                .context("invalid monitor download request")?;
            if total > MAX_PROBE_BYTES {
                bail!("monitor download size {total} exceeds limit {MAX_PROBE_BYTES}");
            }
            let chunk = Bytes::from(vec![0x5a; PROBE_CHUNK_SIZE]);
            let mut sent = 0u64;
            while sent < total {
                let remaining = (total - sent) as usize;
                let data = if remaining >= chunk.len() {
                    chunk.clone()
                } else {
                    chunk.slice(..remaining)
                };
                sent += data.len() as u64;
                framed
                    .send(Message::Data(data))
                    .await
                    .context("failed to send monitor download data")?;
            }
            debug!(total, "monitor download 完成");
        }
        OP_INFO => {
            let unix_time = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0);
            let uptime = started.elapsed().as_secs();
            framed
                .send(Message::Data(info_response(unix_time, uptime)))
                .await
                .context("failed to send monitor info")?;
        }
        other => bail!("unknown monitor opcode {other}"),
    }
    Ok(())
}
