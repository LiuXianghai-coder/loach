//! 流量拦截层。
//!
//! 提供两种实现方案，最终都应将拦截到的 TCP 流与 [`crate::tunnel::Tunnel`]
//! 对接，实现本地流量经服务端中转：
//!
//! - [`tun`]：跨平台的 TUN 虚拟网卡方案（方案 A，当前默认）；
//! - [`tproxy`]：Linux 透明代理方案（方案 B，尚未实现）。

use anyhow::Result;

use crate::config::ClientConfig;

mod capture;
mod direct;
mod dns;
mod dns_cache;
mod dns_flush;
mod icmp;
mod packet;
#[cfg(any(target_os = "linux", target_os = "windows"))]
mod resolver;
mod route;
mod sniff;
pub mod tproxy;
pub mod tun;
mod udp;

/// 启动流量拦截。
pub async fn run(config: &ClientConfig) -> Result<()> {
    tun::run(config).await
}
