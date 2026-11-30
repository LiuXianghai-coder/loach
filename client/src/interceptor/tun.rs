//! (方案 A) TUN 虚拟网卡拦截。
//!
//! 流程：
//! 1. 使用 `tun` 创建并配置虚拟网卡；
//! 2. 将网卡上的 IP 包送入 `netstack-smoltcp` 用户态协议栈，由它完成 TCP 握手；
//! 3. 每建立一条 TCP 连接，就向服务端打开一条隧道并将连接双向转发。

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use anyhow::{Context, Result, bail};
use futures_util::{SinkExt, StreamExt};
use loach_common::{crypto::Authenticator, protocol::TargetAddr};
use netstack_smoltcp::{StackBuilder, TcpListener};
use tokio::{sync::mpsc, task::JoinSet};
use tracing::{debug, info, trace, warn};
use tun::AbstractDevice;

use super::route::{install as install_routes, ipv4_netmask, ipv6_netmask};
use crate::{
    config::{ClientConfig, DnsMode, parse_cidr},
    tunnel::Tunnel,
};

/// TCP 在 IP 头中的协议号。
const TCP_PROTOCOL: u8 = 6;

/// 读取 IPv4/IPv6 包头中的上层协议号。
fn ip_protocol(packet: &[u8]) -> Option<u8> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => packet.get(9).copied(),
        Some(6) => packet.get(6).copied(),
        _ => None,
    }
}

/// 启动 TUN 流量拦截，直到进程被终止。
pub async fn run(config: &ClientConfig) -> Result<()> {
    let tun_configuration = build_configuration(config)?;
    let device = tun::create_as_async(&tun_configuration).with_context(|| {
        format!(
            "failed to create TUN device `{}`（需要 root/管理员权限）",
            config.tun.name
        )
    })?;
    debug!("loach_client config: {config}");

    let device_name = device
        .tun_name()
        .unwrap_or_else(|_| config.tun.name.clone());
    info!(device = %device_name, mtu = config.tun.mtu, "TUN 设备已创建");

    let server_addrs = Arc::new(resolve_server(&config.server.address).await?);
    let server_ips: Vec<IpAddr> = server_addrs.iter().map(|addr| addr.ip()).collect();
    let _routes = install_routes(config, &device_name, &server_ips);

    let framed = device.into_framed();
    let (mut tun_sink, mut tun_stream) = framed.split();

    let (stack, runner, _udp_socket, tcp_listener) = StackBuilder::default()
        .enable_tcp(true)
        .mtu(config.tun.mtu as usize)
        .stack_buffer_size(2048)
        .tcp_buffer_size(4096)
        .build()
        .context("failed to build userspace TCP/IP stack")?;
    let tcp_listener = tcp_listener.context("userspace stack did not create a TCP listener")?;
    debug!(mtu = config.tun.mtu, "用户态 TCP/IP 栈已启动");
    if let Some(runner) = runner {
        tokio::spawn(async move {
            if let Err(error) = runner.await {
                warn!(%error, "netstack runner exited");
            }
        });
    }

    let (mut stack_sink, mut stack_stream) = stack.split();
    let authenticator = Arc::new(
        Authenticator::new(config.server.token.as_bytes()).context("invalid server token")?,
    );

    // netstack 输出与 ICMP 回复共用同一个 TUN 写入通道。
    let (tun_tx, mut tun_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        while let Some(packet) = tun_rx.recv().await {
            if let Err(error) = tun_sink.send(packet).await {
                warn!(%error, "failed to write packet to TUN");
                break;
            }
        }
        debug!("TUN 写入任务结束");
    });

    // TUN -> netstack；DNS/ICMP Echo 请求改走隧道，由服务端代为处理。
    let intercept_dns = config.dns.mode == DnsMode::Server;
    if config.dns.filter_aaaa && !intercept_dns {
        warn!("dns.filter_aaaa 仅在 dns.mode = \"server\" 时生效");
    }
    let filter_aaaa = config.dns.filter_aaaa;
    let forward_server_addrs = Arc::clone(&server_addrs);
    let forward_authenticator = Arc::clone(&authenticator);
    let forward_tun_tx = tun_tx.clone();
    let tun_mtu = usize::from(config.tun.mtu);
    tokio::spawn(async move {
        let mut packets = 0u64;
        let mut dropped_non_tcp = 0u64;
        while let Some(packet) = tun_stream.next().await {
            match packet {
                Ok(packet) => {
                    packets += 1;
                    trace!(len = packet.len(), packets, "TUN -> netstack IP 包");
                    if packets == 1 {
                        debug!(len = packet.len(), "收到第一个 TUN IP 包");
                    }
                    if packets % 1024 == 0 {
                        debug!(packets, "TUN -> netstack 包计数");
                    }

                    if intercept_dns {
                        if let Some(query) = super::dns::parse_query(&packet) {
                            trace!(
                                server = %query.destination,
                                port = query.destination_port,
                                "拦截 DNS 查询"
                            );
                            let server_addrs = Arc::clone(&forward_server_addrs);
                            let authenticator = Arc::clone(&forward_authenticator);
                            let tun_tx = forward_tun_tx.clone();
                            tokio::spawn(async move {
                                if let Err(error) = super::dns::forward(
                                    query,
                                    &server_addrs,
                                    &authenticator,
                                    &tun_tx,
                                    tun_mtu,
                                    filter_aaaa,
                                )
                                .await
                                {
                                    let error = loach_common::error::format_chain(error.chain());
                                    debug!(%error, "DNS 转发失败");
                                }
                            });
                            continue;
                        }
                    }

                    if let Some(request) = super::icmp::parse_echo_request(&packet) {
                        trace!(
                            source = %request.source,
                            destination = %request.destination,
                            "拦截 ICMP Echo 请求"
                        );
                        let server_addrs = Arc::clone(&forward_server_addrs);
                        let authenticator = Arc::clone(&forward_authenticator);
                        let tun_tx = forward_tun_tx.clone();
                        tokio::spawn(async move {
                            if let Err(error) = super::icmp::forward(
                                request,
                                &server_addrs,
                                &authenticator,
                                &tun_tx,
                            )
                            .await
                            {
                                let error = loach_common::error::format_chain(error.chain());
                                debug!(%error, "ICMP 转发失败");
                            }
                        });
                        continue;
                    }

                    let protocol = ip_protocol(&packet);
                    if protocol != Some(TCP_PROTOCOL) {
                        dropped_non_tcp += 1;
                        if dropped_non_tcp == 1 {
                            debug!(
                                ?protocol,
                                len = packet.len(),
                                "TUN 目前只代理 TCP、DNS 与 ICMP Echo，其他协议的包会被丢弃"
                            );
                        } else if dropped_non_tcp % 1024 == 0 {
                            debug!(dropped_non_tcp, "非 TCP/DNS/ICMP 包持续被丢弃");
                        }
                    }
                    if let Err(error) = stack_sink.send(packet).await {
                        warn!(%error, "failed to feed TUN packet to netstack");
                        break;
                    }
                }
                Err(error) => {
                    warn!(%error, "failed to read packet from TUN");
                    break;
                }
            }
        }
        debug!(packets, "TUN -> netstack 任务结束");
    });

    // netstack -> TUN
    tokio::spawn(async move {
        let mut packets = 0u64;
        while let Some(packet) = stack_stream.next().await {
            match packet {
                Ok(packet) => {
                    packets += 1;
                    trace!(len = packet.len(), packets, "netstack -> TUN IP 包");
                    if packets == 1 {
                        debug!(len = packet.len(), "向 TUN 写入第一个 IP 包");
                    }
                    if packets % 1024 == 0 {
                        debug!(packets, "netstack -> TUN 包计数");
                    }
                    if tun_tx.send(packet).is_err() {
                        debug!("TUN 写入通道已关闭");
                        break;
                    }
                }
                Err(error) => {
                    warn!(%error, "netstack packet error");
                    break;
                }
            }
        }
        debug!(packets, "netstack -> TUN 任务结束");
    });

    info!(server = %config.server.address, "流量拦截已启动");
    accept_connections(tcp_listener, server_addrs, authenticator).await
}

fn build_configuration(config: &ClientConfig) -> Result<tun::Configuration> {
    let (address, prefix) = parse_cidr(&config.tun.address)?;
    let netmask = match address {
        IpAddr::V4(_) => IpAddr::V4(ipv4_netmask(prefix)),
        IpAddr::V6(_) => IpAddr::V6(ipv6_netmask(prefix)),
    };

    let mut configuration = tun::Configuration::default();
    configuration
        .tun_name(&config.tun.name)
        .address(address)
        .netmask(netmask)
        .mtu(config.tun.mtu)
        .up();
    Ok(configuration)
}

/// 在安装 TUN 路由之前解析服务端地址并缓存，避免后续建连依赖 DNS。
async fn resolve_server(address: &str) -> Result<Vec<SocketAddr>> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(address)
        .await
        .with_context(|| format!("failed to resolve server address `{address}`"))?
        .collect();
    if addrs.is_empty() {
        bail!("server address `{address}` resolved to no addresses");
    }

    let mut unique: Vec<SocketAddr> = Vec::new();
    for addr in addrs {
        if !unique.contains(&addr) {
            unique.push(addr);
        }
    }
    Ok(unique)
}

async fn accept_connections(
    mut tcp_listener: TcpListener,
    server_addrs: Arc<Vec<SocketAddr>>,
    authenticator: Arc<Authenticator>,
) -> Result<()> {
    let mut connections = JoinSet::new();
    while let Some((stream, local_addr, remote_addr)) = tcp_listener.next().await {
        let target = TargetAddr::from(remote_addr);
        debug!(%local_addr, target = %target, "准备建立隧道连接");
        info!(%local_addr, target = %target, "拦截到 TCP 连接");

        let server_addrs = Arc::clone(&server_addrs);
        let authenticator = Arc::clone(&authenticator);
        connections.spawn(async move {
            match Tunnel::connect(&server_addrs, target.clone(), &authenticator).await {
                Ok(tunnel) => {
                    debug!(%local_addr, target = %target, "隧道已建立，开始双向转发");
                    if let Err(error) = tunnel.relay(stream).await {
                        let closed = loach_common::error::is_connection_closed(error.chain());
                        let error = loach_common::error::format_chain(error.chain());
                        if closed {
                            // 本地应用取消连接、对端提前关闭等属于正常结束。
                            debug!(
                                %local_addr,
                                target = %target,
                                %error,
                                "隧道转发因对端断开而结束"
                            );
                        } else {
                            warn!(%local_addr, target = %target, %error, "隧道转发失败");
                        }
                    }
                }
                Err(error) => {
                    let error = loach_common::error::format_chain(error.chain());
                    warn!(%local_addr, target = %target, %error, "建立隧道连接失败");
                }
            }
        });

        while connections.try_join_next().is_some() {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> ClientConfig {
        ClientConfig::parse(
            r#"
[server]
address = "127.0.0.1:8443"
token = "secret"

[tun]
name = "loach0"
mtu = 1500
address = "10.88.0.1/24"

[route]
cidrs = ["0.0.0.0/0"]
exclude = ["127.0.0.0/8"]
"#,
        )
        .unwrap()
    }

    #[test]
    fn builds_tun_configuration() {
        assert!(build_configuration(&sample_config()).is_ok());
    }

    #[test]
    fn reads_ip_protocol_from_packets() {
        let mut ipv4 = [0u8; 20];
        ipv4[0] = 0x45;
        ipv4[9] = TCP_PROTOCOL;
        assert_eq!(ip_protocol(&ipv4), Some(TCP_PROTOCOL));

        let mut ipv6 = [0u8; 40];
        ipv6[0] = 0x60;
        ipv6[6] = 17;
        assert_eq!(ip_protocol(&ipv6), Some(17));

        assert_eq!(ip_protocol(&[]), None);
        assert_eq!(ip_protocol(&[0x45]), None);
    }

    #[tokio::test]
    async fn resolves_server_ip() {
        let addresses = resolve_server("127.0.0.1:8443").await.unwrap();
        assert_eq!(addresses, vec![SocketAddr::from(([127, 0, 0, 1], 8443))]);
    }

    #[tokio::test]
    async fn rejects_empty_server_resolution() {
        // `invalid:99999` 不是可解析的地址，解析应当失败。
        assert!(resolve_server("invalid:99999").await.is_err());
    }
}
