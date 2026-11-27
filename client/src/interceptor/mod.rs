//! 流量拦截层。
//!
//! 提供两种实现方案，最终都应将拦截到的 TCP 流与 [`crate::tunnel::Tunnel`]
//! 对接，实现本地流量经服务端中转：
//!
//! - [`tun`]：跨平台的 TUN 虚拟网卡方案（方案 A）；
//! - [`tproxy`]：Linux 透明代理方案（方案 B）。

pub mod tproxy;
pub mod tun;
