//! (方案 B) Linux 透明代理拦截。
//!
//! TODO:
//! 1. 使用 `iptables`/`nftables` 将流量重定向到本地监听端口；
//! 2. 通过 `getsockopt(SO_ORIGINAL_DST)`（`socket2`/`nix`）取出原始目标地址；
//! 3. 将连接交给 [`crate::tunnel::Tunnel`] 转发。

use anyhow::{Result, bail};

/// 启动 Linux 透明代理拦截。
#[cfg(target_os = "linux")]
pub async fn run() -> Result<()> {
    bail!("透明代理拦截尚未实现：需要完成 SO_ORIGINAL_DST 提取与 iptables 规则安装")
}

/// 透明代理模式仅支持 Linux。
#[cfg(not(target_os = "linux"))]
pub async fn run() -> Result<()> {
    bail!("透明代理模式仅支持 Linux")
}
