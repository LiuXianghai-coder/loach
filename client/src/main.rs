//! Loach 客户端入口：初始化日志、加载配置并启动 TUN 流量拦截。

use std::{env, path::PathBuf, process};

use anyhow::Result;
use loach_client::{config::ClientConfig, interceptor};
use loach_common::cli::{CliError, ColorChoice, Options};
use tokio::signal;
use tracing::info;
use tracing_subscriber::fmt::time::ChronoLocal;

const DEFAULT_CONFIG_PATH: &str = "config/client.toml";
const USAGE: &str = "\
用法: loach-client [选项] [配置文件]

选项:
  --color=<when>  日志颜色输出: auto（默认，终端下着色）、always、never
      --no-color  等价于 --color=never
  -h, --help      显示本帮助
";

#[tokio::main]
async fn main() -> Result<()> {
    let options = match Options::parse_from(env::args_os()) {
        Ok(options) => options,
        Err(CliError::Help) => {
            print!("{USAGE}");
            return Ok(());
        }
        Err(error) => {
            eprintln!("错误: {error}\n\n{USAGE}");
            process::exit(2);
        }
    };
    init_tracing(options.color);

    let path = options
        .config_path
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH));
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

fn init_tracing(color: ColorChoice) {
    let filter = match std::env::var("RUST_LOG") {
        Ok(value) if !value.trim().is_empty() => {
            let value = loach_common::cli::extend_rust_log_with_plugin(&value);
            tracing_subscriber::EnvFilter::try_new(value)
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"))
        }
        _ => tracing_subscriber::EnvFilter::new("info"),
    };
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_timer(ChronoLocal::rfc_3339())
        .with_ansi(color.ansi())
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
