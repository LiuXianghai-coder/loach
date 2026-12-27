//! Loach 客户端入口：初始化日志、加载配置并启动 TUN 流量拦截。

use std::{
    env,
    path::{Path, PathBuf},
    process,
};

use anyhow::Result;
use loach_client::{config::ClientConfig, interceptor};
use loach_common::cli::{CliError, ColorChoice, Options};
use tokio::signal;
use tracing::info;
use tracing_subscriber::fmt::time::ChronoLocal;

const DEFAULT_CONFIG_PATH: &str = "loach_client.toml";
const USAGE: &str = "\
用法: loach-client [选项] [配置文件]

未指定配置文件时，默认读取当前目录下的 loach_client.toml。

选项:
  --color=<when>  日志颜色输出: auto（默认，终端下着色）、always、never
      --no-color  等价于 --color=never
  -h, --help      显示本帮助
";

/// 确定配置文件路径：显式指定的路径优先；否则查找当前目录下的默认配置文件。
fn resolve_config_path(explicit: Option<PathBuf>, directory: &Path) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return Some(path);
    }
    let default_path = directory.join(DEFAULT_CONFIG_PATH);
    default_path.is_file().then_some(default_path)
}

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

    let path = match resolve_config_path(options.config_path, Path::new(".")) {
        Some(path) => path,
        None => {
            eprintln!("错误: 未指定配置文件，且当前目录下不存在 `{DEFAULT_CONFIG_PATH}`。");
            eprintln!(
                "请通过命令行参数指定配置文件路径，例如: loach-client /path/to/loach_client.toml"
            );
            eprintln!("\n{USAGE}");
            process::exit(2);
        }
    };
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_explicit_config_path() {
        let directory = tempfile::tempdir().unwrap();
        let explicit = directory.path().join("custom.toml");
        assert_eq!(
            resolve_config_path(Some(explicit.clone()), directory.path()),
            Some(explicit)
        );
    }

    #[test]
    fn finds_default_config_in_current_directory() {
        let directory = tempfile::tempdir().unwrap();
        let default = directory.path().join(DEFAULT_CONFIG_PATH);
        std::fs::write(&default, "").unwrap();
        assert_eq!(resolve_config_path(None, directory.path()), Some(default));
    }

    #[test]
    fn returns_none_when_default_config_is_missing() {
        let directory = tempfile::tempdir().unwrap();
        assert_eq!(resolve_config_path(None, directory.path()), None);
    }
}
