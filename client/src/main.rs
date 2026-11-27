//! Loach 客户端入口：初始化日志、加载配置并启动 TUN 流量拦截。

use std::{env, path::PathBuf};

use anyhow::Result;
use loach_client::{config::ClientConfig, interceptor};
use tokio::signal;
use tracing::info;
use tracing_subscriber::fmt::time::ChronoLocal;

const DEFAULT_CONFIG_PATH: &str = "config/client.toml";

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();

    let path = config_path();
    let config = ClientConfig::load(&path)?;
    info!(
        config = %path.display(),
        server = %config.server.address,
        tun = %config.tun.name,
        "客户端配置加载完成"
    );

    tokio::select! {
        result = interceptor::run(&config) => result?,
        _ = shutdown_signal() => info!("收到停机信号，客户端退出"),
    }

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
