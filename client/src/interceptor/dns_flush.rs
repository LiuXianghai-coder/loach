//! 启动时清空系统 DNS 缓存。
//!
//! 切换 loach-server（尤其是不同区域的服务器）后，系统解析器仍可能保留旧
//! 服务端视角的解析结果。`dns.mode = "server"` 启动时尽力清空操作系统缓存；
//! 浏览器自身维护的 DNS 缓存不受影响，切换服务端后仍建议重启浏览器或清空
//! 其 DNS 缓存。

use std::process::Stdio;
use std::time::Duration;

use tokio::{process::Command, time::timeout};
use tracing::{debug, info};

/// 单条清缓存命令的超时时间。
const FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

/// 尽力清空系统 DNS 缓存；命令不存在或失败时静默忽略。
pub(super) async fn flush_system_cache() {
    #[cfg(target_os = "linux")]
    {
        let mut flushed = false;
        if run("resolvectl", &["flush-caches"]).await {
            info!("已清空 systemd-resolved 的 DNS 缓存");
            flushed = true;
        }
        // nscd 未安装/未运行时命令会失败，直接忽略。
        if run("nscd", &["-i", "hosts"]).await {
            info!("已清空 nscd 的 hosts 缓存");
            flushed = true;
        }
        if !flushed {
            debug!("未找到可用的系统 DNS 缓存刷新工具");
        }
    }

    #[cfg(target_os = "windows")]
    {
        if run("ipconfig", &["/flushdns"]).await {
            info!("已清空 Windows DNS 客户端缓存");
        } else {
            debug!("刷新 Windows DNS 缓存失败");
        }
    }

    #[cfg(target_os = "macos")]
    {
        let _ = run("dscacheutil", &["-flushcache"]).await;
        let _ = run("killall", &["-HUP", "mDNSResponder"]).await;
        info!("已清空 macOS DNS 缓存");
    }
}

#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
async fn run(program: &str, args: &[&str]) -> bool {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    matches!(
        timeout(FLUSH_TIMEOUT, command.status()).await,
        Ok(Ok(status)) if status.success()
    )
}
