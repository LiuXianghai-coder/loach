//! Loach 服务端入口：监听端口、处理会话并支持优雅停机。

use std::{env, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail};
use futures_util::StreamExt;
use loach_common::{codec::TunnelCodec, crypto::Authenticator, protocol::Message};
use loach_server::{config::ServerConfig, relay, session};
use tokio::{
    net::{TcpListener, TcpStream},
    signal,
    task::JoinSet,
    time::timeout,
};
use tokio_util::codec::Framed;
use tracing::{debug, info, warn};
use tracing_subscriber::fmt::time::ChronoLocal;

const DEFAULT_CONFIG_PATH: &str = "config/server.toml";
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();

    let path = config_path();
    let config = ServerConfig::load(&path)?;
    info!(
        config = %path.display(),
        listen = %config.server.listen,
        "服务端配置加载完成"
    );

    run(config).await
}

async fn run(config: ServerConfig) -> Result<()> {
    let listener = TcpListener::bind(&config.server.listen)
        .await
        .with_context(|| format!("failed to listen on `{}`", config.server.listen))?;
    let authenticator = Arc::new(
        Authenticator::new(config.server.token.as_bytes()).context("invalid server token")?,
    );
    let connect_timeout = Duration::from_secs(config.timeout.connect_secs);
    let idle_timeout = Duration::from_secs(config.timeout.idle_secs);

    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    let mut sessions = JoinSet::new();

    info!(listen = %config.server.listen, "开始监听连接");
    loop {
        tokio::select! {
            _ = &mut shutdown => {
                info!("收到停机信号");
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((socket, peer)) => {
                        debug!(%peer, "接受新的隧道连接");
                        let authenticator = Arc::clone(&authenticator);
                        sessions.spawn(async move {
                            if let Err(error) = handle_connection(
                                socket,
                                peer,
                                authenticator,
                                connect_timeout,
                                idle_timeout,
                            )
                            .await
                            {
                                warn!(%peer, %error, "会话异常结束");
                            }
                        });
                    }
                    Err(error) => warn!(%error, "接受连接失败"),
                }
            }
            Some(result) = sessions.join_next(), if !sessions.is_empty() => {
                if let Err(error) = result {
                    warn!(%error, "会话任务异常退出");
                }
            }
        }
    }

    // 停止接收新连接，给正在运行的会话一点时间自然结束。
    let _ = timeout(SHUTDOWN_GRACE, async {
        while sessions.join_next().await.is_some() {}
    })
    .await;
    sessions.shutdown().await;
    info!("服务端已停止");
    Ok(())
}

async fn handle_connection(
    socket: TcpStream,
    peer: SocketAddr,
    authenticator: Arc<Authenticator>,
    connect_timeout: Duration,
    idle_timeout: Duration,
) -> Result<()> {
    socket
        .set_nodelay(true)
        .context("failed to set TCP_NODELAY")?;

    let mut framed = Framed::new(socket, TunnelCodec::new());
    debug!(%peer, "等待握手帧");
    let first = timeout(connect_timeout, framed.next())
        .await
        .context("timed out waiting for handshake")?
        .context("connection closed before handshake")?
        .context("failed to decode handshake")?;

    let handshake = match first {
        Message::Handshake(handshake) => handshake,
        other => bail!("expected handshake frame, got {other:?}"),
    };
    debug!(
        %peer,
        target = %handshake.target,
        token_len = handshake.token.len(),
        "收到握手帧"
    );

    debug!(%peer, target = %handshake.target, "正在连接目标主机");
    let upstream = session::open_upstream(&handshake, &authenticator, connect_timeout)
        .await
        .with_context(|| format!("failed to establish session for {peer}"))?;
    let upstream_local = upstream
        .local_addr()
        .map(|addr| addr.to_string())
        .unwrap_or_else(|_| "unknown".to_owned());
    debug!(
        %peer,
        target = %handshake.target,
        upstream_local = %upstream_local,
        "目标主机连接已建立"
    );
    info!(%peer, target = %handshake.target, "会话已建立");

    debug!(%peer, target = %handshake.target, "开始双向转发");
    let stats = relay::relay(framed, upstream, idle_timeout).await?;
    debug!(
        %peer,
        sent = stats.client_to_upstream,
        received = stats.upstream_to_client,
        "会话已关闭"
    );
    Ok(())
}

fn config_path() -> PathBuf {
    env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH))
}

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_timer(ChronoLocal::rfc_3339())
        .init();
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal as unix_signal};

        let mut terminate =
            unix_signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
        tokio::select! {
            _ = signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }

    #[cfg(not(unix))]
    {
        let _ = signal::ctrl_c().await;
    }
}
