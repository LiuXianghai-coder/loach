//! Monitor 插件：周期测量客户端与服务端隧道链路的延迟、丢包与上下行速率。

pub mod protocol;
pub mod server;
pub mod stats;

use std::{
    net::SocketAddr,
    sync::{Arc, RwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt, future::BoxFuture};
use loach_common::{codec::TunnelCodec, mux::TunnelIo, protocol::Message};
use tokio::{io::AsyncWriteExt, net::TcpListener, time::timeout};
use tokio_util::{codec::Framed, sync::CancellationToken};
use tracing::{debug, info, warn};

use crate::Plugin;
use crate::config::MonitorConfig;

use self::protocol::{
    MAX_PROBE_BYTES, OP_DOWNLOAD, OP_UPLOAD, PROBE_CHUNK_SIZE, info_request, parse_info_response,
    parse_size_payload, ping_request, size_payload,
};
use self::stats::{MonitorReport, throughput_mbps};

/// 单次 Ping 的超时时间。
const PING_TIMEOUT: Duration = Duration::from_secs(5);
/// 一次探测操作的基础超时时间；较大的测速载荷按大小延长。
const BASE_PROBE_TIMEOUT: Duration = Duration::from_secs(30);
/// 吞吐测速每 MiB 追加的超时时间。
const PROBE_TIMEOUT_PER_MIB: Duration = Duration::from_secs(2);

/// Monitor 插件依赖的隧道连接能力，由客户端连接池实现。
pub trait MonitorTransport: Send + Sync + 'static {
    /// 打开一条已经完成握手、目标为 `TargetAddr::Monitor` 的隧道流。
    fn open_monitor(&self) -> BoxFuture<'static, Result<Box<dyn TunnelIo>>>;
}

struct MonitorInner {
    config: MonitorConfig,
    transport: Arc<dyn MonitorTransport>,
    latest: RwLock<Option<MonitorReport>>,
}

/// Monitor 插件。
pub struct MonitorPlugin {
    inner: Arc<MonitorInner>,
}

impl MonitorPlugin {
    /// 根据配置与传输实现创建插件。
    pub fn new(config: MonitorConfig, transport: Arc<dyn MonitorTransport>) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            inner: Arc::new(MonitorInner {
                config,
                transport,
                latest: RwLock::new(None),
            }),
        })
    }

    /// 最近一次监测结果。
    pub fn latest_report(&self) -> Option<MonitorReport> {
        self.inner
            .latest
            .read()
            .ok()
            .and_then(|report| report.clone())
    }

    /// 立即执行一轮探测并返回结果（周期任务与测试使用）。
    pub async fn collect_report(&self) -> MonitorReport {
        self.inner.collect_report().await
    }
}

impl Plugin for MonitorPlugin {
    fn name(&self) -> &'static str {
        "monitor"
    }

    fn start(&self, shutdown: CancellationToken) -> Result<()> {
        if !self.inner.config.enabled {
            return Ok(());
        }
        let inner = Arc::clone(&self.inner);
        let probe_shutdown = shutdown.clone();
        tokio::spawn(async move {
            run_loop(inner, probe_shutdown).await;
        });
        if let Some(listen) = self.inner.config.listen.clone() {
            let latest = Arc::new(MetricsState {
                inner: Arc::clone(&self.inner),
            });
            let http_shutdown = shutdown;
            tokio::spawn(async move {
                serve_metrics(listen, latest, http_shutdown).await;
            });
        }
        Ok(())
    }
}

struct MetricsState {
    inner: Arc<MonitorInner>,
}

impl MonitorInner {
    async fn collect_report(&self) -> MonitorReport {
        let mut samples = Vec::with_capacity(self.config.ping_count as usize);
        for seq in 0..self.config.ping_count {
            let sample = match self.ping_once(seq).await {
                Ok(duration) => Some(duration),
                Err(error) => {
                    debug!(seq, %error, "monitor ping 失败");
                    None
                }
            };
            samples.push(sample);
        }

        let upload_mbps = if self.config.upload_kb > 0 {
            let total = self.config.upload_kb * 1024;
            match self.upload_once(total).await {
                Ok(mbps) => Some(mbps),
                Err(error) => {
                    warn!(total, %error, "monitor 上行测速失败");
                    None
                }
            }
        } else {
            None
        };

        let download_mbps = if self.config.download_kb > 0 {
            let total = self.config.download_kb * 1024;
            match self.download_once(total).await {
                Ok(mbps) => Some(mbps),
                Err(error) => {
                    warn!(total, %error, "monitor 下行测速失败");
                    None
                }
            }
        } else {
            None
        };

        let server_uptime_secs = match self.info_once().await {
            Ok((_unix, uptime)) => Some(uptime),
            Err(error) => {
                debug!(%error, "monitor info 查询失败");
                None
            }
        };

        MonitorReport::from_samples(
            unix_now(),
            &samples,
            upload_mbps,
            download_mbps,
            server_uptime_secs,
        )
    }

    async fn open_framed(&self) -> Result<Framed<Box<dyn TunnelIo>, TunnelCodec>> {
        let stream = self.transport.open_monitor().await?;
        Ok(Framed::new(stream, TunnelCodec::new()))
    }

    async fn ping_once(&self, seq: u32) -> Result<Duration> {
        let mut framed = self.open_framed().await?;
        let payload = ping_request(seq);
        let started = Instant::now();
        framed
            .send(Message::Data(payload.clone()))
            .await
            .context("failed to send monitor ping")?;
        let frame = timeout(PING_TIMEOUT, framed.next())
            .await
            .context("monitor ping timed out")?
            .context("monitor stream closed before ping reply")?
            .context("failed to decode monitor ping reply")?;
        let elapsed = started.elapsed();
        match frame {
            Message::Data(reply) if reply == payload => {}
            other => bail!("unexpected monitor ping reply: {other:?}"),
        }
        let _ = framed.send(Message::Close).await;
        Ok(elapsed)
    }

    async fn upload_once(&self, total: u64) -> Result<f64> {
        if total > MAX_PROBE_BYTES {
            bail!("monitor upload size {total} exceeds limit {MAX_PROBE_BYTES}");
        }
        let mut framed = self.open_framed().await?;
        let header = size_payload(OP_UPLOAD, total);
        let chunk = Bytes::from(vec![0x5a; PROBE_CHUNK_SIZE]);
        let started = Instant::now();
        framed
            .send(Message::Data(header))
            .await
            .context("failed to send monitor upload header")?;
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
                .context("failed to send monitor upload data")?;
        }
        let frame = timeout(probe_timeout(total), framed.next())
            .await
            .context("monitor upload timed out")?
            .context("monitor stream closed before upload ack")?
            .context("failed to decode monitor upload ack")?;
        let elapsed = started.elapsed();
        let ack = match frame {
            Message::Data(payload) => {
                parse_size_payload(&payload, OP_UPLOAD).context("invalid monitor upload ack")?
            }
            other => bail!("unexpected monitor upload reply: {other:?}"),
        };
        if ack != total {
            bail!("monitor upload ack mismatch: sent {total}, acked {ack}");
        }
        let _ = framed.send(Message::Close).await;
        Ok(throughput_mbps(total, elapsed))
    }

    async fn download_once(&self, total: u64) -> Result<f64> {
        if total > MAX_PROBE_BYTES {
            bail!("monitor download size {total} exceeds limit {MAX_PROBE_BYTES}");
        }
        let mut framed = self.open_framed().await?;
        let header = size_payload(OP_DOWNLOAD, total);
        let started = Instant::now();
        framed
            .send(Message::Data(header))
            .await
            .context("failed to send monitor download request")?;
        let mut received = 0u64;
        let deadline = probe_timeout(total);
        while received < total {
            let frame = timeout(deadline, framed.next())
                .await
                .context("monitor download timed out")?
                .context("monitor stream closed before download completed")?
                .context("failed to decode monitor download frame")?;
            match frame {
                Message::Data(data) => received += data.len() as u64,
                Message::Close => {
                    bail!("monitor download closed early: received {received} of {total}")
                }
                other => bail!("unexpected monitor download frame: {other:?}"),
            }
        }
        let elapsed = started.elapsed();
        let _ = framed.send(Message::Close).await;
        Ok(throughput_mbps(total, elapsed))
    }

    async fn info_once(&self) -> Result<(u64, u64)> {
        let mut framed = self.open_framed().await?;
        framed
            .send(Message::Data(info_request()))
            .await
            .context("failed to send monitor info request")?;
        let frame = timeout(PING_TIMEOUT, framed.next())
            .await
            .context("monitor info timed out")?
            .context("monitor stream closed before info reply")?
            .context("failed to decode monitor info reply")?;
        let payload = match frame {
            Message::Data(payload) => payload,
            other => bail!("unexpected monitor info reply: {other:?}"),
        };
        let info = parse_info_response(&payload).context("invalid monitor info reply")?;
        let _ = framed.send(Message::Close).await;
        Ok(info)
    }
}

async fn run_loop(inner: Arc<MonitorInner>, shutdown: CancellationToken) {
    let interval = Duration::from_secs(inner.config.interval_secs.max(1));
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = ticker.tick() => {
                let report = inner.collect_report().await;
                if let Ok(mut latest) = inner.latest.write() {
                    *latest = Some(report.clone());
                }
                if report.loss_pct >= 100.0 {
                    warn!(
                        target: "loach_plugin::monitor",
                        "monitor: {report}（全部 ping 失败，请确认 loach-server 已更新并启用 [plugins.monitor] enabled = true）"
                    );
                } else {
                    info!(target: "loach_plugin::monitor", "monitor: {report}");
                }
            }
        }
    }
}

async fn serve_metrics(listen: String, state: Arc<MetricsState>, shutdown: CancellationToken) {
    let addr: SocketAddr = match listen.parse() {
        Ok(addr) => addr,
        Err(error) => {
            warn!(listen = %listen, %error, "monitor 指标监听地址无效");
            return;
        }
    };
    let listener = match TcpListener::bind(addr).await {
        Ok(listener) => listener,
        Err(error) => {
            warn!(%addr, %error, "monitor 指标 HTTP 端口监听失败");
            return;
        }
    };
    info!(%addr, "monitor 指标 HTTP 接口已启动（GET /metrics）");
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            accepted = listener.accept() => {
                match accepted {
                    Ok((mut stream, _)) => {
                        let state = Arc::clone(&state);
                        tokio::spawn(async move {
                            let _ = handle_metrics_connection(&mut stream, &state).await;
                        });
                    }
                    Err(error) => warn!(%error, "monitor 指标 HTTP accept 失败"),
                }
            }
        }
    }
}

async fn handle_metrics_connection(
    stream: &mut tokio::net::TcpStream,
    state: &MetricsState,
) -> Result<()> {
    let mut request = vec![0u8; 1024];
    let read = timeout(
        Duration::from_secs(2),
        tokio::io::AsyncReadExt::read(stream, &mut request),
    )
    .await
    .context("timed out reading metrics request")?
    .context("failed to read metrics request")?;
    let request = String::from_utf8_lossy(&request[..read]);
    let first_line = request.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let (status, body) = if method == "GET" && path == "/metrics" {
        let body = state
            .inner
            .latest
            .read()
            .ok()
            .and_then(|report| report.clone())
            .map(|report| report.to_json())
            .unwrap_or_else(|| "null".to_owned());
        ("200 OK", body)
    } else {
        ("404 Not Found", "{\"error\":\"not found\"}".to_owned())
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(response.as_bytes())
        .await
        .context("failed to write metrics response")?;
    let _ = stream.shutdown().await;
    Ok(())
}

fn probe_timeout(total: u64) -> Duration {
    let extra = Duration::from_secs(total / (1024 * 1024) * PROBE_TIMEOUT_PER_MIB.as_secs());
    BASE_PROBE_TIMEOUT + extra
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::DuplexStream;

    /// 用内存 duplex 流模拟服务端 Monitor 会话。
    struct DuplexTransport;

    impl MonitorTransport for DuplexTransport {
        fn open_monitor(&self) -> BoxFuture<'static, Result<Box<dyn TunnelIo>>> {
            Box::pin(async {
                let (client, server) = tokio::io::duplex(512 * 1024);
                tokio::spawn(async move {
                    let framed = Framed::new(server as DuplexStream, TunnelCodec::new());
                    if let Err(error) = server::handle(framed).await {
                        debug!(%error, "mock monitor server 退出");
                    }
                });
                Ok(Box::new(client) as Box<dyn TunnelIo>)
            })
        }
    }

    fn test_config() -> MonitorConfig {
        MonitorConfig {
            enabled: true,
            interval_secs: 1,
            ping_count: 3,
            upload_kb: 32,
            download_kb: 64,
            listen: None,
        }
    }

    #[tokio::test]
    async fn collects_latency_and_throughput_report() {
        let plugin = MonitorPlugin::new(test_config(), Arc::new(DuplexTransport)).unwrap();
        let report = plugin.collect_report().await;
        assert_eq!(report.loss_pct, 0.0);
        assert!(report.rtt_avg_ms >= 0.0);
        assert!(report.upload_mbps.is_some());
        assert!(report.download_mbps.is_some());
        assert!(report.server_uptime_secs.is_some());
    }

    #[tokio::test]
    async fn disables_throughput_when_size_zero() {
        let mut config = test_config();
        config.upload_kb = 0;
        config.download_kb = 0;
        let plugin = MonitorPlugin::new(config, Arc::new(DuplexTransport)).unwrap();
        let report = plugin.collect_report().await;
        assert_eq!(report.upload_mbps, None);
        assert_eq!(report.download_mbps, None);
    }

    #[tokio::test]
    async fn records_loss_when_transport_fails() {
        struct FailingTransport;
        impl MonitorTransport for FailingTransport {
            fn open_monitor(&self) -> BoxFuture<'static, Result<Box<dyn TunnelIo>>> {
                Box::pin(async { bail!("cannot connect") })
            }
        }
        let mut config = test_config();
        config.ping_count = 2;
        let plugin = MonitorPlugin::new(config, Arc::new(FailingTransport)).unwrap();
        let report = plugin.collect_report().await;
        assert_eq!(report.loss_pct, 100.0);
        assert_eq!(report.upload_mbps, None);
    }

    #[tokio::test]
    async fn serves_latest_report_over_http() {
        let plugin = MonitorPlugin::new(test_config(), Arc::new(DuplexTransport)).unwrap();
        let report = plugin.collect_report().await;
        *plugin.inner.latest.write().unwrap() = Some(report);
        let state = MetricsState {
            inner: Arc::clone(&plugin.inner),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            handle_metrics_connection(&mut stream, &state)
                .await
                .unwrap();
        });
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        server.await.unwrap();
        assert!(response.contains("200 OK"));
        assert!(response.contains("\"loss_pct\""));
    }
}
