//! Loach 客户端入口：初始化日志、加载配置并启动流量拦截。

use std::{env, path::PathBuf};

use anyhow::Result;
use loach_client::config::ClientConfig;
use tracing::{info, warn};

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

    warn!("流量拦截层（TUN/TProxy）尚未实现，当前版本仅完成项目骨架");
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
    tracing_subscriber::fmt().with_env_filter(filter).init();
}
