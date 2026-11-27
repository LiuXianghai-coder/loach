//! (方案 A) TUN 虚拟网卡拦截。
//!
//! TODO:
//! 1. 使用 `tun` crate 创建并配置虚拟网卡（地址、MTU、路由）；
//! 2. 使用 `smoltcp`（或 netstack-lwip）在用户态解析 IP/TCP 包，
//!    从 SYN 包中提取真实目标地址并维护连接状态；
//! 3. 将每条捕获到的连接交给 [`crate::tunnel::Tunnel`] 转发。

use anyhow::{Result, bail};

use crate::config::ClientConfig;

/// 启动 TUN 流量拦截。
pub async fn run(_config: &ClientConfig) -> Result<()> {
    bail!("TUN 流量拦截尚未实现：需要基于 tun + smoltcp 完成虚拟网卡与用户态协议栈")
}
