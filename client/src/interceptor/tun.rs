//! (方案 A) TUN 虚拟网卡拦截。
//!
//! 流程：
//! 1. 使用 `tun` 创建并配置虚拟网卡；
//! 2. TCP 包送入 `netstack-smoltcp` 用户态协议栈，由它完成 TCP 握手；
//! 3. 每建立一条 TCP 连接，就向服务端打开一条 mux stream 并双向转发；
//! 4. DNS、ICMP Echo 与通用 UDP 数据报在进入协议栈前拦截，经隧道转发。

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use futures_util::{SinkExt, StreamExt};
use loach_common::{crypto::Authenticator, protocol::TargetAddr};
use netstack_smoltcp::{StackBuilder, TcpListener};
use tokio::{sync::mpsc, task::JoinSet};
use tracing::{debug, info, trace, warn};
use tun::AbstractDevice;

use super::dns::DirectDomains;
use super::dns_cache::{DnsCache, default_cache_path};
use super::route::{install as install_routes, ipv4_netmask, ipv6_netmask};
use crate::{
    config::{ClientConfig, DnsMode, parse_cidr},
    mux::{MuxOptions, MuxPool},
};

/// TCP 在 IP 头中的协议号。
const TCP_PROTOCOL: u8 = 6;
/// UDP 在 IP 头中的协议号。
const UDP_PROTOCOL: u8 = 17;

/// 读取 IPv4/IPv6 包头中的上层协议号。
fn ip_protocol(packet: &[u8]) -> Option<u8> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => packet.get(9).copied(),
        Some(6) => packet.get(6).copied(),
        _ => None,
    }
}

/// IP 包中 TCP/UDP 的源/目的地址与端口，用于 debug 日志。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PacketFlow {
    protocol: &'static str,
    source: IpAddr,
    source_port: u16,
    destination: IpAddr,
    destination_port: u16,
}

/// 解析 TCP/UDP 包的四元组；其他协议、分片或带扩展头的报文返回 `None`。
fn packet_flow(packet: &[u8]) -> Option<PacketFlow> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => packet_flow_ipv4(packet),
        Some(6) => packet_flow_ipv6(packet),
        _ => None,
    }
}

fn packet_flow_ipv4(packet: &[u8]) -> Option<PacketFlow> {
    if packet.len() < 20 {
        return None;
    }
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    if header_len < 20 || packet.len() < header_len + 4 {
        return None;
    }
    // 非首片分片没有完整的上层头部，端口不可信。
    if u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff != 0 {
        return None;
    }
    let protocol = match packet[9] {
        TCP_PROTOCOL => "TCP",
        UDP_PROTOCOL => "UDP",
        _ => return None,
    };
    Some(PacketFlow {
        protocol,
        source: IpAddr::V4(Ipv4Addr::new(
            packet[12], packet[13], packet[14], packet[15],
        )),
        source_port: u16::from_be_bytes([packet[header_len], packet[header_len + 1]]),
        destination: IpAddr::V4(Ipv4Addr::new(
            packet[16], packet[17], packet[18], packet[19],
        )),
        destination_port: u16::from_be_bytes([packet[header_len + 2], packet[header_len + 3]]),
    })
}

fn packet_flow_ipv6(packet: &[u8]) -> Option<PacketFlow> {
    // 暂时不处理带扩展头的 IPv6 报文。
    if packet.len() < 40 + 4 {
        return None;
    }
    let protocol = match packet[6] {
        TCP_PROTOCOL => "TCP",
        UDP_PROTOCOL => "UDP",
        _ => return None,
    };
    Some(PacketFlow {
        protocol,
        source: IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?)),
        source_port: u16::from_be_bytes([packet[40], packet[41]]),
        destination: IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?)),
        destination_port: u16::from_be_bytes([packet[42], packet[43]]),
    })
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

    let server_addrs = resolve_server(&config.server.address).await?;
    let server_ips: Vec<IpAddr> = server_addrs.iter().map(|addr| addr.ip()).collect();
    // 必须在安装 TUN 路由之前解析直连域名，否则系统解析器会把查询送进 TUN。
    let direct_domains =
        super::dns::DirectDomains::resolve(&config.route.normalized_exclude_domains()?).await;
    let direct_addrs = direct_domains.addresses();
    if !direct_addrs.is_empty() {
        info!(
            domains = ?config.route.exclude_domains,
            addresses = direct_addrs.len(),
            "直连域名已在本地解析"
        );
    }
    let _routes = install_routes(config, &device_name, &server_ips, &direct_addrs);
    let cache = load_dns_cache(config, &direct_domains);
    if let Some(cache) = &cache {
        if let Some(path) = cache.path() {
            info!(path = %path.display(), "服务端 DNS 缓存已启用");
        }
        spawn_cache_flush(Arc::clone(cache));
    }
    if config.dns.cache && config.dns.mode != DnsMode::Server {
        debug!("dns.cache 仅在 dns.mode = \"server\" 时生效");
    }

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
    let authenticator =
        Authenticator::new(config.server.token.as_bytes()).context("invalid server token")?;
    let pool = Arc::new(MuxPool::new(
        server_addrs,
        authenticator,
        MuxOptions::new(config.mux.connections, config.mux.max_streams),
    ));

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
    let direct_domains = Arc::new(direct_domains);
    let forward_direct = Arc::clone(&direct_domains);
    let forward_cache = cache.clone();
    let forward_pool = Arc::clone(&pool);
    let forward_tun_tx = tun_tx.clone();
    let tun_mtu = usize::from(config.tun.mtu);
    tokio::spawn(async move {
        let mut packets = 0u64;
        let mut dropped_other = 0u64;
        let udp_flows = super::udp::UdpFlows::new();
        let udp_forwarder = super::udp::UdpForwarder::new(
            Arc::clone(&forward_pool),
            forward_tun_tx.clone(),
            tun_mtu,
        );
        while let Some(packet) = tun_stream.next().await {
            match packet {
                Ok(packet) => {
                    packets += 1;
                    trace!(len = packet.len(), packets, "TUN -> netstack IP 包");
                    if let Some(flow) = packet_flow(&packet) {
                        debug!(
                            protocol = flow.protocol,
                            source = %flow.source,
                            source_port = flow.source_port,
                            destination = %flow.destination,
                            destination_port = flow.destination_port,
                            len = packet.len(),
                            "发送 IP 包"
                        );
                    }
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
                            let pool = Arc::clone(&forward_pool);
                            let tun_tx = forward_tun_tx.clone();
                            let direct = Arc::clone(&forward_direct);
                            let cache = forward_cache.clone();
                            tokio::spawn(async move {
                                if let Err(error) = super::dns::forward(
                                    query,
                                    &pool,
                                    &tun_tx,
                                    tun_mtu,
                                    filter_aaaa,
                                    &direct,
                                    cache.as_deref(),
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
                        let pool = Arc::clone(&forward_pool);
                        let tun_tx = forward_tun_tx.clone();
                        tokio::spawn(async move {
                            if let Err(error) = super::icmp::forward(request, &pool, &tun_tx).await
                            {
                                let error = loach_common::error::format_chain(error.chain());
                                debug!(%error, "ICMP 转发失败");
                            }
                        });
                        continue;
                    }

                    if let Some(datagram) = super::udp::parse(&packet) {
                        udp_flows.dispatch(datagram, &udp_forwarder);
                        continue;
                    }

                    let protocol = ip_protocol(&packet);
                    if protocol != Some(TCP_PROTOCOL) {
                        dropped_other += 1;
                        if dropped_other == 1 {
                            debug!(
                                ?protocol,
                                len = packet.len(),
                                "TUN 目前只代理 TCP、UDP、DNS 与 ICMP Echo，其他协议的包会被丢弃"
                            );
                        } else if dropped_other % 1024 == 0 {
                            debug!(dropped_other, "非 TCP/UDP/DNS/ICMP 包持续被丢弃");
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
    accept_connections(tcp_listener, pool).await
}

/// 加载服务端 DNS 缓存；仅 `dns.mode = "server"` 且开启缓存时使用。
///
/// 直连域名的本地解析结果优先：加载后删除所有与 `route.exclude_domains`
/// 匹配的缓存项，避免历史服务端地址覆盖本地结果。
fn load_dns_cache(config: &ClientConfig, direct_domains: &DirectDomains) -> Option<Arc<DnsCache>> {
    if !config.dns.cache || config.dns.mode != DnsMode::Server {
        return None;
    }
    let path = config
        .dns
        .cache_file
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(default_cache_path);
    let cache = DnsCache::load(Some(path));
    cache.remove_matching(|name| direct_domains.matches(name));
    Some(Arc::new(cache))
}

/// 定期把脏缓存写入文件；异常退出时最多丢失一个刷新周期的更新。
fn spawn_cache_flush(cache: Arc<DnsCache>) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(10));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            if let Err(error) = cache.flush().await {
                let error = loach_common::error::format_chain(error.chain());
                warn!(%error, "写入 DNS 缓存失败");
            }
        }
    });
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

async fn accept_connections(mut tcp_listener: TcpListener, pool: Arc<MuxPool>) -> Result<()> {
    let mut connections = JoinSet::new();
    while let Some((stream, local_addr, remote_addr)) = tcp_listener.next().await {
        let target = TargetAddr::from(remote_addr);
        debug!(%local_addr, target = %target, "准备打开 mux stream");
        debug!(%local_addr, target = %target, "拦截到 TCP 连接");

        let pool = Arc::clone(&pool);
        connections.spawn(async move {
            match pool.connect(target.clone()).await {
                Ok(tunnel) => {
                    debug!(%local_addr, target = %target, "mux stream 已建立，开始双向转发");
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
                    warn!(%local_addr, target = %target, %error, "打开 mux stream 失败");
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

    fn ipv4_packet(protocol: u8) -> Vec<u8> {
        let mut packet = vec![0u8; 24];
        packet[0] = 0x45;
        packet[9] = protocol;
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[93, 184, 216, 34]);
        packet[20..22].copy_from_slice(&12345u16.to_be_bytes());
        packet[22..24].copy_from_slice(&80u16.to_be_bytes());
        packet
    }

    #[test]
    fn parses_packet_flow() {
        let flow = packet_flow(&ipv4_packet(TCP_PROTOCOL)).unwrap();
        assert_eq!(
            flow,
            PacketFlow {
                protocol: "TCP",
                source: "10.0.0.1".parse().unwrap(),
                source_port: 12345,
                destination: "93.184.216.34".parse().unwrap(),
                destination_port: 80,
            }
        );

        let mut packet = vec![0u8; 44];
        packet[0] = 0x60;
        packet[6] = UDP_PROTOCOL;
        packet[8..24].copy_from_slice(&"fd00::1".parse::<Ipv6Addr>().unwrap().octets());
        packet[24..40].copy_from_slice(&"2001:db8::53".parse::<Ipv6Addr>().unwrap().octets());
        packet[40..42].copy_from_slice(&5353u16.to_be_bytes());
        packet[42..44].copy_from_slice(&53u16.to_be_bytes());

        assert_eq!(
            packet_flow(&packet).unwrap(),
            PacketFlow {
                protocol: "UDP",
                source: "fd00::1".parse().unwrap(),
                source_port: 5353,
                destination: "2001:db8::53".parse().unwrap(),
                destination_port: 53,
            }
        );
    }

    #[test]
    fn ignores_non_tcp_udp_and_fragments() {
        assert!(packet_flow(&ipv4_packet(1)).is_none());

        // 非首片分片的端口字段不可信。
        let mut fragment = ipv4_packet(TCP_PROTOCOL);
        fragment[7] = 1;
        assert!(packet_flow(&fragment).is_none());

        assert!(packet_flow(&[]).is_none());
        assert!(packet_flow(&[0x45]).is_none());

        let mut ipv6_icmp = vec![0u8; 44];
        ipv6_icmp[0] = 0x60;
        ipv6_icmp[6] = 58;
        assert!(packet_flow(&ipv6_icmp).is_none());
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

    #[test]
    fn skips_dns_cache_in_client_mode() {
        // 默认配置是 client 模式；即使 cache 默认开启也不应创建缓存。
        assert!(load_dns_cache(&sample_config(), &DirectDomains::default()).is_none());
    }

    #[test]
    fn skips_dns_cache_when_disabled() {
        let mut config = sample_config();
        config.dns.mode = DnsMode::Server;
        config.dns.cache = false;
        assert!(load_dns_cache(&config, &DirectDomains::default()).is_none());
    }

    #[test]
    fn loads_dns_cache_in_server_mode() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("dns.toml");
        let mut config = sample_config();
        config.dns.mode = DnsMode::Server;
        config.dns.cache_file = Some(path.display().to_string());

        let cache = load_dns_cache(&config, &DirectDomains::default()).unwrap();
        assert_eq!(cache.path(), Some(path.as_path()));
    }
}
