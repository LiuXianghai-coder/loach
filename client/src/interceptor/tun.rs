//! (方案 A) TUN 虚拟网卡拦截。
//!
//! 流程：
//! 1. 使用 `tun` 创建并配置虚拟网卡；
//! 2. TCP 包送入 `netstack-smoltcp` 用户态协议栈，由它完成 TCP 握手；
//! 3. 每建立一条 TCP 连接，就向服务端打开一条 mux stream 并双向转发；
//! 4. DNS、ICMP Echo 与通用 UDP 数据报在进入协议栈前拦截，经隧道转发。

use std::{
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    str::FromStr,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use futures_util::{FutureExt, SinkExt, StreamExt};
use loach_common::{
    crypto::Authenticator,
    mux::TunnelIo,
    protocol::{Message, TargetAddr},
    tls::ClientTls,
};
use loach_plugin::{
    PluginRegistry,
    monitor::{MonitorPlugin, MonitorTransport},
};
use netstack_smoltcp::{StackBuilder, TcpListener};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, trace, warn};
use tun::AbstractDevice;

use super::direct::DirectConnector;
use super::dns_cache::{DnsCache, default_cache_path, remove_cache_file, sudo_user_cache_path};
use super::route::{install as install_routes, ipv4_netmask, ipv6_netmask};
use super::sniff::{Classify, MAX_SNIFF_BYTES, PrefixedStream, classify, sniff_initial};
use crate::domain::DomainPatterns;
use crate::tunnel::Tunnel;
use crate::{
    config::{ClientConfig, DirectResolve, DnsMode, parse_cidr},
    mux::{MuxOptions, MuxPool},
};

/// TCP 在 IP 头中的协议号。
const TCP_PROTOCOL: u8 = 6;

/// 识别首个 HTTP 请求/TLS ClientHello 的最长等待时间。
///
/// HTTP/HTTPS 客户端在连接建立后立即发送请求；只有服务端先发言的协议
/// （如 SMTP/IMAP）需要等满这个时间再按隧道转发。
const SNIFF_TIMEOUT: Duration = Duration::from_millis(300);

/// 隧道建立后，等待迟到首包以判断是否应改走直连的额外时间。
///
/// 预连接、连接池空闲 socket 等场景下，TCP 已建立但 ClientHello/HTTP 请求
/// 可能在 300ms 之后才发出；这段窗口用于在首包数据到达后重新做一次识别。
const LATE_SNIFF_HOLD: Duration = Duration::from_secs(2);

/// 尽力发送隧道 Close 帧的超时时间。
const CLOSE_SEND_TIMEOUT: Duration = Duration::from_secs(5);

/// 切换为直连前通知服务端关闭 tunnel stream 的超时时间。
const SWITCH_CLOSE_TIMEOUT: Duration = Duration::from_millis(500);

/// 隧道转发单次读取的字节数。
const RELAY_BUFFER_SIZE: usize = 64 * 1024;

/// 用户态协议栈每条 TCP 连接的单向窗口（字节）。
///
/// netstack-smoltcp 会为每个 socket 分配 4 份该大小的缓冲（smoltcp 收发
/// 缓冲 + 异步读写环）。库默认约 320 KiB/份，单条连接约 1.3 MiB；本机应用
/// 到用户态协议栈的 RTT 极低，64 KiB 已足够，高并发时能显著降低内存占用。
const TCP_SOCKET_BUFFER_SIZE: u32 = 64 * 1024;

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
    // 先让上次异常退出可能遗留的 Windows NRPT 规则失效，避免启动失败时系统
    // DNS 仍指向已不存在的虚拟 DNS 地址而全部超时。
    #[cfg(target_os = "windows")]
    super::resolver::cleanup_stale_rules(&config.tun.name);
    // 客户端本地解析使用的 DNS：只影响引导解析、本地直连解析等客户端自身
    // 发起的查询，不要求与服务端 `[dns] upstream` 相同。
    let configured_dns = config.dns.local_upstream_addrs()?;
    if let Some(upstreams) = &configured_dns {
        info!(?upstreams, "客户端本地 DNS 解析器");
    }
    let capture_expression = config
        .capture
        .filter
        .as_deref()
        .map(str::trim)
        .filter(|expression| !expression.is_empty());
    let capture_filter = capture_expression
        .map(super::capture::Filter::parse)
        .transpose()
        .context("invalid capture.filter")?;
    // 必须在安装 TUN 路由前解析 host 主机名，否则本地 DNS 查询会进入 TUN。
    // 抓包过滤只影响日志，始终使用本地解析（local_upstream 或系统 DNS）。
    let capture_filter = match capture_filter {
        Some(filter) => Some(
            filter
                .resolve_hostnames(configured_dns.as_deref())
                .await
                .context("failed to resolve capture.filter host")?,
        ),
        None => None,
    };
    if let Some(expression) = capture_expression {
        debug!(filter = %expression, "抓包过滤规则已启用");
    }
    let mut capture = super::capture::Capture::new(capture_filter, config.capture.per_packet);
    let tls = client_tls(config)?;

    // 服务端地址解析与能力探测必须在创建 TUN、安装路由之前完成：
    // 此时 DNS 查询与到服务端的连接都走物理网络。
    let server_addrs = resolve_server(&config.server.address, configured_dns.as_deref()).await?;
    let server_ipv6 = match crate::mux::probe_capabilities(&server_addrs, tls.as_ref()).await {
        Some(capabilities) => {
            debug!(ipv6 = capabilities.ipv6(), "服务端能力探测完成");
            capabilities.ipv6()
        }
        None => {
            warn!(
                "无法探测服务端能力（连接失败、TLS 配置不匹配或服务端版本过旧），\
                 按支持 IPv6 处理"
            );
            true
        }
    };

    // 服务端没有 IPv6 出口时关闭客户端的 IPv6 代理，避免浏览器把资源
    // 发往服务端无法到达的 IPv6 地址。
    let mut adjusted = config.clone();
    if !server_ipv6 {
        let had_ipv6 = adjusted.tun.ipv6_address.is_some()
            || adjusted.route.cidrs.iter().any(|cidr| cidr.contains(':'));
        adjusted = disable_ipv6_proxying(adjusted);
        if had_ipv6 {
            info!("服务端没有 IPv6 出口，已跳过 IPv6 TUN 地址与路由");
        }
        if adjusted.dns.mode == DnsMode::Server {
            info!("服务端没有 IPv6 出口，已自动过滤 AAAA 查询");
        } else {
            warn!(
                "服务端没有 IPv6 出口，但 dns.mode = \"client\"，无法拦截 DNS 过滤 AAAA；\
                 IPv6 流量已不再进入 TUN"
            );
        }
        if parse_cidr(&adjusted.tun.address)
            .map(|(address, _)| address.is_ipv6())
            .unwrap_or(false)
        {
            warn!("tun.address 是 IPv6，但服务端没有 IPv6 出口；请改用 IPv4 TUN 地址");
        }
    }
    let config = &adjusted;
    let server_ips: Vec<IpAddr> = server_addrs.iter().map(|addr| addr.ip()).collect();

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
    // Windows/wintun 会忽略配置的 MTU（实际为 65535），用户态协议栈必须使用
    // 设备的真实 MTU，否则应用发出的大包会被丢弃。
    let tun_mtu = device.mtu().unwrap_or(config.tun.mtu);
    info!(device = %device_name, mtu = tun_mtu, "TUN 设备已创建");

    // 解析排除域名模式；实际匹配发生在 HTTP 请求/TLS ClientHello 中。
    let exclude_domains = Arc::new(config.route.normalized_exclude_domains()?);
    let installed = install_routes(config, &device_name, &server_ips);
    let ipv6_ready = installed.ipv6_ready;
    let local_resolver = super::dns::LocalResolver::new(installed.dns_upstreams);
    let direct = Arc::new(DirectConnector::new(
        &installed.direct_devices,
        &server_addrs,
    ));
    if !exclude_domains.is_empty() && !direct.is_available() {
        warn!(
            "route.exclude_domains 已配置，但当前平台/物理路由无法建立直连；\
             命中的连接将被拒绝（不经过 loach-server）"
        );
    }
    let _routes = installed.guard;
    let server_id = {
        let mut addresses: Vec<String> = server_addrs.iter().map(ToString::to_string).collect();
        addresses.sort();
        addresses.join(",")
    };
    let cache = load_dns_cache(config, &exclude_domains, &server_id);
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
        .mtu(tun_mtu as usize)
        .stack_buffer_size(2048)
        .tcp_buffer_size(4096)
        .tcp_recv_buffer_size(TCP_SOCKET_BUFFER_SIZE)
        .tcp_send_buffer_size(TCP_SOCKET_BUFFER_SIZE)
        .build()
        .context("failed to build userspace TCP/IP stack")?;
    let tcp_listener = tcp_listener.context("userspace stack did not create a TCP listener")?;
    debug!(mtu = tun_mtu, "用户态 TCP/IP 栈已启动");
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
        tls,
    ));
    // 直连域名的 DNS 解析来源：默认本地物理网卡；配置 direct_resolve = "server"
    // 时复用隧道 DNS 服务，由服务端使用自己的 `[dns] upstream` 解析。
    let direct_resolver = if config.dns.direct_resolve == DirectResolve::Server {
        if config.dns.mode == DnsMode::Server {
            info!("直连域名将经隧道由服务端 DNS 解析");
            Arc::new(super::dns::InternalResolver::Tunnel(Arc::clone(&pool)))
        } else {
            warn!(
                "dns.direct_resolve = \"server\" 仅在 dns.mode = \"server\" 时生效，\
                 已改用本地解析"
            );
            Arc::new(super::dns::InternalResolver::Local(local_resolver))
        }
    } else {
        Arc::new(super::dns::InternalResolver::Local(local_resolver))
    };
    start_plugins(config, &pool);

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
    // 服务端没有 IPv6 出口时自动过滤 AAAA，优先使用 IPv4；客户端没有可用的
    // IPv6 TUN 地址、或 route.cidrs 中没有 IPv6 网段时也必须过滤，否则应用
    // 可能直接使用物理 IPv6 绕过代理。
    let ipv6_proxied = ipv6_proxying_enabled(config, ipv6_ready);
    let filter_aaaa = effective_filter_aaaa(config, server_ipv6) || !ipv6_proxied;
    if server_ipv6 && !ipv6_proxied {
        if intercept_dns {
            info!(
                "未启用 IPv6 代理（缺少可用的 tun.ipv6_address 或 IPv6 网段），\
                 已自动过滤 AAAA 查询，避免应用改用未经代理的 IPv6"
            );
        } else {
            warn!(
                "未启用 IPv6 代理（缺少可用的 tun.ipv6_address 或 IPv6 网段）且 \
                 dns.mode = \"client\"，应用可能直接使用物理 IPv6 绕过代理"
            );
        }
    }
    let forward_domains = Arc::clone(&exclude_domains);
    let forward_resolver = Arc::clone(&direct_resolver);
    let forward_cache = cache.clone();
    let forward_pool = Arc::clone(&pool);
    let forward_tun_tx = tun_tx.clone();
    let tun_mtu = usize::from(tun_mtu);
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
                    // 抓包过滤本身有一定开销；日志级别未打开时完全跳过。
                    // 配置了 `capture.filter` 时，状态变化日志以 info 输出，
                    // 因此默认级别下也需要解析；没有 filter 时仍只在
                    // debug/trace 下解析，避免正常使用时的逐包开销。
                    let capture_log_enabled = tracing::enabled!(tracing::Level::DEBUG)
                        || tracing::enabled!(tracing::Level::TRACE)
                        || (capture.filtered() && tracing::enabled!(tracing::Level::INFO));
                    if capture_log_enabled {
                        if let Some(hit) = capture.observe(&packet, forward_cache.as_deref()) {
                            let message = if capture.filtered() {
                                "命中抓包规则"
                            } else {
                                "发送 IP 包"
                            };
                            // 只在流的进程/域名/应用协议变化时输出 debug；
                            // 同一连接上的后续数据包降为 trace，避免大流量时
                            // 逐包写日志拖慢 TUN 处理。
                            macro_rules! log_hit {
                                ($level:ident) => {
                                    $level!(
                                        protocol = hit.protocol.as_str(),
                                        source = %hit.source,
                                        source_port = hit.source_port.unwrap_or(0),
                                        destination = %hit.destination,
                                        destination_port = hit.destination_port.unwrap_or(0),
                                        process = hit.process.as_deref().unwrap_or("-"),
                                        pid = hit.pid.unwrap_or(0),
                                        domains = %hit.domains.join(","),
                                        app = hit.app.map(|app| app.as_str()).unwrap_or("-"),
                                        len = packet.len(),
                                        "{}",
                                        message
                                    );
                                };
                            }
                            if hit.state_changed || capture.per_packet() {
                                log_hit!(info);
                            } else {
                                log_hit!(trace);
                            }
                        }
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
                            let domains = Arc::clone(&forward_domains);
                            let resolver = Arc::clone(&forward_resolver);
                            let cache = forward_cache.clone();
                            tokio::spawn(async move {
                                let direct_access = super::dns::DirectAccess {
                                    domains: &domains,
                                    resolver: &resolver,
                                };
                                if let Err(error) = super::dns::forward(
                                    query,
                                    &pool,
                                    &tun_tx,
                                    tun_mtu,
                                    filter_aaaa,
                                    direct_access,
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

    // 路由与 TUN 读写任务都已就绪后再接管系统 resolver（Linux 改写
    // resolv.conf，Windows 配置 TUN 网卡 DNS 与 NRPT 规则），避免接管生效后
    // 查询在路由/转发任务就绪前就指向不可达的虚拟地址而超时；退出时恢复。
    // 必须声明在 _routes 之后，确保先撤销 DNS 接管再删除路由。
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    let _resolver = {
        let guard = super::resolver::SystemResolverGuard::install(config, &device_name);
        if config.dns.mode == DnsMode::Server {
            // 切换服务端（尤其是不同区域）后系统解析器可能仍缓存旧服务端的答案。
            super::dns_flush::flush_system_cache().await;
        }
        guard
    };

    info!(server = %config.server.address, "流量拦截已启动");
    accept_connections(tcp_listener, pool, exclude_domains, direct).await
}

/// 客户端插件使用的 Monitor 传输实现：复用 `MuxPool` 打开 `TargetAddr::Monitor` 会话。
struct PoolMonitorTransport {
    pool: Arc<MuxPool>,
}

impl MonitorTransport for PoolMonitorTransport {
    fn open_monitor(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Box<dyn TunnelIo>>> + Send>>
    {
        let pool = Arc::clone(&self.pool);
        Box::pin(async move {
            let tunnel = pool
                .connect(TargetAddr::Monitor)
                .await
                .context("failed to connect monitor session")?;
            let parts = tunnel.into_inner().into_parts();
            Ok(Box::new(parts.io) as Box<dyn TunnelIo>)
        })
    }
}

/// 根据 `[plugins]` 配置启动插件；插件失败不影响代理主流程。
fn start_plugins(config: &ClientConfig, pool: &Arc<MuxPool>) {
    let monitor = &config.plugins.monitor;
    if !monitor.enabled {
        return;
    }
    let transport = Arc::new(PoolMonitorTransport {
        pool: Arc::clone(pool),
    });
    let plugin = match MonitorPlugin::new(monitor.clone(), transport) {
        Ok(plugin) => plugin,
        Err(error) => {
            warn!(%error, "monitor 插件初始化失败，已跳过");
            return;
        }
    };
    let mut registry = PluginRegistry::new();
    registry.register(Arc::new(plugin));
    registry.start(CancellationToken::new());
}

/// 根据配置加载客户端 TLS 参数；未启用时返回 `None`。
fn client_tls(config: &ClientConfig) -> Result<Option<ClientTls>> {
    if !config.tls.enabled {
        return Ok(None);
    }
    let cert = config
        .tls
        .server_cert
        .as_deref()
        .context("tls.server_cert is required when tls.enabled = true")?;
    let tls = ClientTls::load(Path::new(cert), &config.tls.server_name)
        .context("failed to initialize TLS")?;
    info!(cert = %cert, "TLS 传输加密已启用");
    Ok(Some(tls))
}

/// 服务端没有 IPv6 出口时，关闭客户端的 IPv6 TUN 地址与路由。
fn disable_ipv6_proxying(mut config: ClientConfig) -> ClientConfig {
    config.tun.ipv6_address = None;
    config.route.cidrs.retain(|cidr| !cidr.contains(':'));
    config
}

/// 是否过滤 AAAA 查询：显式配置或服务端没有 IPv6 出口。
///
/// 调用方还需要合并 [`ipv6_proxying_enabled`] 的结果（见 `run`）。
fn effective_filter_aaaa(config: &ClientConfig, server_ipv6: bool) -> bool {
    config.dns.filter_aaaa || !server_ipv6
}

/// 客户端是否真正在代理 IPv6：TUN 有可用地址，且 `route.cidrs` 包含 IPv6 网段。
fn ipv6_proxying_enabled(config: &ClientConfig, ipv6_ready: bool) -> bool {
    ipv6_ready && config.route.cidrs.iter().any(|cidr| cidr.contains(':'))
}

/// 加载服务端 DNS 缓存；仅 `dns.mode = "server"` 且开启缓存时使用。
///
/// 直连域名始终走物理网卡解析，不读也不写缓存。加载后还会删除所有与
/// `route.exclude_domains` 匹配的旧缓存项，避免历史服务端地址（可能被污染
/// 或不可直连）残留。
fn load_dns_cache(
    config: &ClientConfig,
    exclude_domains: &DomainPatterns,
    server_id: &str,
) -> Option<Arc<DnsCache>> {
    if config.dns.mode != DnsMode::Server {
        return None;
    }
    let configured_path = config.dns.cache_file.is_some();
    let path = config
        .dns
        .cache_file
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(default_cache_path);
    // 启动时总是丢弃持久化的旧缓存，避免继续使用上次运行（或其他服务端/
    // 区域）留下的解析结果；本次会话中仍会重新建立缓存。
    remove_cache_file(&path);
    if !configured_path {
        // sudo 会把 HOME 重置为 /root，一并清理原始登录用户家目录下的遗留文件。
        if let Some(sudo_path) = sudo_user_cache_path() {
            if sudo_path != path {
                remove_cache_file(&sudo_path);
            }
        }
    }
    if !config.dns.cache {
        return None;
    }
    let cache = DnsCache::load_for_server(Some(path), server_id);
    cache.remove_matching(|name| exclude_domains.matches(name));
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
///
/// 配置了 `dns.local_upstream` 且 `server.address` 为域名时，使用客户端本地
/// 可达的上游解析，不依赖宿主机 DNS。引导解析发生在隧道建立之前，因此不能
/// 委托给服务端。
async fn resolve_server(
    address: &str,
    upstreams: Option<&[SocketAddr]>,
) -> Result<Vec<SocketAddr>> {
    let addrs: Vec<SocketAddr> = if let Some(upstreams) = upstreams {
        if let Ok(TargetAddr::Domain { host, port }) = TargetAddr::from_str(address) {
            super::dns::resolve_with_upstreams(&host, port, upstreams)
                .await
                .with_context(|| format!("failed to resolve server address `{address}`"))?
        } else {
            tokio::net::lookup_host(address)
                .await
                .with_context(|| format!("failed to resolve server address `{address}`"))?
                .collect()
        }
    } else {
        tokio::net::lookup_host(address)
            .await
            .with_context(|| format!("failed to resolve server address `{address}`"))?
            .collect()
    };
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
    pool: Arc<MuxPool>,
    exclude_domains: Arc<DomainPatterns>,
    direct: Arc<DirectConnector>,
) -> Result<()> {
    // 与连接池容量一致：池已满时让 acceptor 等待，而不是为每个新连接
    // 无限创建转发任务（每个任务还会持有用户态协议栈的 socket 缓冲）。
    let limit = Arc::new(tokio::sync::Semaphore::new(pool.capacity()));
    let mut connections = JoinSet::new();
    while let Some((mut stream, local_addr, remote_addr)) = tcp_listener.next().await {
        let Ok(permit) = Arc::clone(&limit).acquire_owned().await else {
            break;
        };
        let target = TargetAddr::from(remote_addr);
        debug!(%local_addr, target = %target, "拦截到 TCP 连接");

        let pool = Arc::clone(&pool);
        let exclude_domains = Arc::clone(&exclude_domains);
        let direct = Arc::clone(&direct);
        connections.spawn(async move {
            let _permit = permit;

            // 只对 HTTP/HTTPS 等浏览器协议做域名识别；非 HTTP/TLS 的
            // 首包会立即返回，不会等待超时。
            let sniffed = sniff_initial(&mut stream, SNIFF_TIMEOUT).await;
            let domain = sniffed.domain.clone();
            let excluded = domain
                .as_deref()
                .is_some_and(|name| exclude_domains.matches(name));
            if let Some(name) = &domain {
                debug!(
                    %local_addr,
                    target = %target,
                    %name,
                    direct = excluded,
                    "应用层域名识别完成"
                );
            }

            if excluded {
                let name = domain.as_deref().unwrap_or("-");
                forward_direct(
                    stream,
                    sniffed.prefix,
                    remote_addr,
                    local_addr,
                    &target,
                    name,
                    direct.as_ref(),
                )
                .await;
                return;
            }

            // 未命中排除列表：把已读取的首包拼回本地流，交给隧道转发。
            let local = PrefixedStream::new(sniffed.prefix, stream);
            // 首包未能在 300ms 内给出结论时（预连接、连接池空闲 socket 等），
            // 隧道建立后继续用首个上行数据识别；命中排除列表且服务端尚未发言
            // 时关闭隧道改走物理网卡直连。
            let late_exclusion = !exclude_domains.is_empty() && domain.is_none();
            match pool.connect(target.clone()).await {
                Ok(tunnel) => {
                    debug!(%local_addr, target = %target, "mux stream 已建立，开始双向转发");
                    let result = if late_exclusion {
                        match relay_tunneled(local, tunnel, &target, exclude_domains.as_ref()).await
                        {
                            TunnelOutcome::Finished(result) => result,
                            TunnelOutcome::SwitchToDirect {
                                local,
                                pending,
                                domain,
                            } => {
                                debug!(
                                    %local_addr,
                                    target = %target,
                                    %domain,
                                    "迟到首包命中直连域名，改为物理网卡直连"
                                );
                                forward_direct(
                                    local,
                                    pending,
                                    remote_addr,
                                    local_addr,
                                    &target,
                                    &domain,
                                    direct.as_ref(),
                                )
                                .await;
                                return;
                            }
                        }
                    } else {
                        tunnel.relay(local).await
                    };
                    if let Err(error) = result {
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

/// 通过物理网卡把本地流直连到目标。
///
/// `pending` 是已经读取但尚未转发的字节（首包识别结果），必须先原样写入
/// 上游，再进入普通双向转发。
async fn forward_direct<L>(
    local: L,
    mut pending: Vec<u8>,
    remote_addr: SocketAddr,
    local_addr: SocketAddr,
    target: &TargetAddr,
    domain: &str,
    direct: &DirectConnector,
) where
    L: AsyncRead + AsyncWrite + Unpin,
{
    let mut upstream = match direct.connect(remote_addr).await {
        Ok(upstream) => upstream,
        Err(error) => {
            // 命中排除列表时不允许回退到 loach-server，否则请求仍会经过
            // 服务端，违背 exclude_domains 的语义。
            warn!(
                %local_addr,
                target = %target,
                domain = %domain,
                %error,
                "直连域名无法建立物理网卡连接，已关闭本地连接"
            );
            return;
        }
    };
    debug!(
        %local_addr,
        target = %target,
        domain = %domain,
        "直连域名：通过物理网卡直接转发"
    );
    if !pending.is_empty() {
        match timeout(Duration::from_secs(10), upstream.write_all(&pending)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                debug!(
                    %local_addr,
                    target = %target,
                    domain = %domain,
                    %error,
                    "写入直连目标失败"
                );
                return;
            }
            Err(_) => {
                debug!(
                    %local_addr,
                    target = %target,
                    domain = %domain,
                    "写入直连目标超时"
                );
                return;
            }
        }
        pending.clear();
    }
    if let Err(error) = super::direct::relay(local, upstream).await {
        let closed = loach_common::error::is_connection_closed(error.chain());
        let error = loach_common::error::format_chain(error.chain());
        if closed {
            debug!(
                %local_addr,
                target = %target,
                domain = %domain,
                %error,
                "直连转发因对端断开而结束"
            );
        } else {
            warn!(
                %local_addr,
                target = %target,
                domain = %domain,
                %error,
                "直连转发失败"
            );
        }
    }
}

/// 隧道转发结果。
enum TunnelOutcome<L> {
    /// 已按隧道完成转发（可能包含错误）。
    Finished(Result<()>),
    /// 迟到首包命中排除列表，调用方应改用物理网卡直连。
    SwitchToDirect {
        local: L,
        pending: Vec<u8>,
        domain: String,
    },
}

/// 在隧道上双向转发，同时对迟到的首包做一次排除域名识别。
///
/// 300ms 内没有可识别首包的连接（预连接、连接池空闲 socket 等）会先按
/// 隧道转发；一旦首个上行数据到达并识别出命中 `exclude_domains` 的域名，
/// 且服务端还没有返回任何数据，就丢弃隧道并把已读字节原样交给调用方改走
/// 直连。服务端先发言的协议无法再安全切换，保持隧道转发。
async fn relay_tunneled<L, T>(
    local: L,
    tunnel: Tunnel<T>,
    target: &TargetAddr,
    exclude_domains: &DomainPatterns,
) -> TunnelOutcome<L>
where
    L: AsyncRead + AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
{
    let (mut tunnel_sink, mut tunnel_stream) = tunnel.into_inner().split();
    let (mut local_read, mut local_write) = tokio::io::split(local);

    let mut pending = Vec::new();
    let mut decided = false;
    let mut local_eof = false;
    let mut tunnel_closed = false;
    let mut server_spoke = false;
    let mut buffer = vec![0u8; RELAY_BUFFER_SIZE];

    let hold = tokio::time::sleep(LATE_SNIFF_HOLD);
    tokio::pin!(hold);
    let mut hold_armed = false;

    loop {
        if local_eof && tunnel_closed {
            break;
        }
        tokio::select! {
            next = tunnel_stream.next(), if !tunnel_closed => {
                match next {
                    Some(Ok(Message::Data(payload))) => {
                        // 服务端先发言后，切换直连会破坏已经开始的协议交互。
                        server_spoke = true;
                        if !decided {
                            decided = true;
                            hold_armed = false;
                            if !pending.is_empty() {
                                if let Err(error) =
                                    send_tunnel_data(&mut tunnel_sink, &pending).await
                                {
                                    return TunnelOutcome::Finished(Err(error));
                                }
                                pending.clear();
                            }
                        }
                        if let Err(error) = local_write.write_all(&payload).await {
                            return TunnelOutcome::Finished(
                                Err(error).context("failed to write to local stream"),
                            );
                        }
                    }
                    Some(Ok(Message::Close)) => {
                        // 与 Tunnel::relay 一致：只驱动一次 shutdown 发出 FIN。
                        let _ = local_write.shutdown().now_or_never();
                        tunnel_closed = true;
                    }
                    Some(Ok(Message::Handshake(_))) => {
                        return TunnelOutcome::Finished(Err(anyhow::anyhow!(
                            "unexpected handshake frame after session was established"
                        )));
                    }
                    Some(Err(error)) => {
                        return TunnelOutcome::Finished(
                            Err(error).context("failed to decode tunnel frame"),
                        );
                    }
                    None => tunnel_closed = true,
                }
            }
            read = local_read.read(&mut buffer), if !local_eof => {
                match read {
                    Ok(0) => {
                        local_eof = true;
                        if !decided {
                            decided = true;
                            hold_armed = false;
                            if !pending.is_empty() {
                                if let Err(error) =
                                    send_tunnel_data(&mut tunnel_sink, &pending).await
                                {
                                    return TunnelOutcome::Finished(Err(error));
                                }
                                pending.clear();
                            }
                        }
                        if !tunnel_closed {
                            match timeout(
                                CLOSE_SEND_TIMEOUT,
                                tunnel_sink.send(Message::Close),
                            )
                            .await
                            {
                                Ok(Ok(())) => {}
                                Ok(Err(error)) => debug!(%target, %error, "发送 Close 帧失败"),
                                Err(_) => debug!(%target, "发送 Close 帧超时"),
                            }
                        }
                    }
                    Ok(read) => {
                        if decided {
                            if let Err(error) =
                                send_tunnel_data(&mut tunnel_sink, &buffer[..read]).await
                            {
                                return TunnelOutcome::Finished(Err(error));
                            }
                        } else {
                            pending.extend_from_slice(&buffer[..read]);
                            match classify(&pending) {
                                Classify::Done(Some(domain))
                                    if !server_spoke
                                        && exclude_domains.matches(&domain) =>
                                {
                                    // 关闭 yamux stream 的写方向（发送 FIN），让
                                    // 服务端在读取时立即得到 EOF 并放弃连接目标。
                                    // 直接 drop 不会通知对端，服务端会一直等到
                                    // connect_timeout。
                                    let _ = timeout(
                                        SWITCH_CLOSE_TIMEOUT,
                                        tunnel_sink.close(),
                                    )
                                    .await;
                                    return TunnelOutcome::SwitchToDirect {
                                        local: local_read.unsplit(local_write),
                                        pending,
                                        domain,
                                    };
                                }
                                Classify::Done(_) | Classify::NeedMore
                                    if pending.len() >= MAX_SNIFF_BYTES =>
                                {
                                    // 首包过大或无法识别：不再延迟，按隧道转发。
                                    decided = true;
                                    hold_armed = false;
                                    if let Err(error) =
                                        send_tunnel_data(&mut tunnel_sink, &pending).await
                                    {
                                        return TunnelOutcome::Finished(Err(error));
                                    }
                                    pending.clear();
                                }
                                Classify::Done(_) => {
                                    decided = true;
                                    hold_armed = false;
                                    if let Err(error) =
                                        send_tunnel_data(&mut tunnel_sink, &pending).await
                                    {
                                        return TunnelOutcome::Finished(Err(error));
                                    }
                                    pending.clear();
                                }
                                Classify::NeedMore => {
                                    hold.as_mut().reset(
                                        tokio::time::Instant::now() + LATE_SNIFF_HOLD,
                                    );
                                    hold_armed = true;
                                }
                            }
                        }
                    }
                    Err(error) => {
                        return TunnelOutcome::Finished(
                            Err(error).context("failed to read from local stream"),
                        );
                    }
                }
            }
            _ = &mut hold, if hold_armed => {
                // 首包始终不完整（少见）：不再延迟转发，按未命中处理。
                decided = true;
                hold_armed = false;
                if !pending.is_empty() {
                    if let Err(error) =
                        send_tunnel_data(&mut tunnel_sink, &pending).await
                    {
                        return TunnelOutcome::Finished(Err(error));
                    }
                    pending.clear();
                }
            }
        }
    }
    TunnelOutcome::Finished(Ok(()))
}

/// 向隧道发送一帧数据。
async fn send_tunnel_data<S>(sink: &mut S, payload: &[u8]) -> Result<()>
where
    S: futures_util::Sink<Message> + Unpin,
    S::Error: std::error::Error + Send + Sync + 'static,
{
    sink.send(Message::Data(Bytes::copy_from_slice(payload)))
        .await
        .context("failed to send data through tunnel")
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
        let addresses = resolve_server("127.0.0.1:8443", None).await.unwrap();
        assert_eq!(addresses, vec![SocketAddr::from(([127, 0, 0, 1], 8443))]);
    }

    #[tokio::test]
    async fn rejects_empty_server_resolution() {
        // `invalid:99999` 不是可解析的地址，解析应当失败。
        assert!(resolve_server("invalid:99999", None).await.is_err());
    }

    #[tokio::test]
    async fn resolves_server_domain_with_local_upstream() {
        let responder = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = responder.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            for _ in 0..2 {
                let (read, peer) = responder.recv_from(&mut buffer).await.unwrap();
                let query = &buffer[..read];
                let mut response = vec![query[0], query[1], 0x81, 0x80, 0, 1];
                response.extend_from_slice(&[0, 1, 0, 0, 0, 0]);
                response.extend_from_slice(&query[12..]);
                response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
                response.extend_from_slice(&[0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
                responder.send_to(&response, peer).await.unwrap();
            }
        });

        let addresses = resolve_server("loach.test:8443", Some(&[upstream]))
            .await
            .unwrap();
        assert_eq!(
            addresses,
            vec!["1.2.3.4:8443".parse::<SocketAddr>().unwrap()]
        );
        server.await.unwrap();
    }

    #[test]
    fn skips_dns_cache_in_client_mode() {
        // 默认配置是 client 模式；即使 cache 默认开启也不应创建缓存。
        assert!(
            load_dns_cache(&sample_config(), &DomainPatterns::default(), "test:8443").is_none()
        );
    }

    #[test]
    fn skips_dns_cache_when_disabled() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("dns.toml");
        let mut config = sample_config();
        config.dns.mode = DnsMode::Server;
        config.dns.cache = false;
        config.dns.cache_file = Some(path.display().to_string());
        assert!(load_dns_cache(&config, &DomainPatterns::default(), "test:8443").is_none());
    }

    #[test]
    fn disables_ipv6_when_server_lacks_it() {
        let config = ClientConfig::parse(
            r#"
[server]
address = "127.0.0.1:8443"
token = "secret"

[tun]
address = "10.88.0.1/24"
ipv6_address = "fd00::1/64"

[route]
cidrs = ["0.0.0.0/0", "2000::/3", "fc00::/7"]
"#,
        )
        .unwrap();

        let adjusted = disable_ipv6_proxying(config.clone());
        assert_eq!(adjusted.tun.ipv6_address, None);
        assert_eq!(adjusted.route.cidrs, vec!["0.0.0.0/0".to_owned()]);
        assert_eq!(config.tun.ipv6_address.as_deref(), Some("fd00::1/64"));
    }

    #[test]
    fn detects_ipv6_proxying_from_tun_and_routes() {
        let mut config = sample_config();
        assert!(
            !ipv6_proxying_enabled(&config, true),
            "没有 IPv6 网段时不应认为在代理 IPv6"
        );

        config.route.cidrs.push("2000::/3".to_owned());
        assert!(ipv6_proxying_enabled(&config, true));
        assert!(
            !ipv6_proxying_enabled(&config, false),
            "TUN 没有 IPv6 地址时不应认为在代理 IPv6"
        );
    }

    #[test]
    fn filters_aaaa_when_server_lacks_ipv6() {
        let mut config = sample_config();
        assert!(!effective_filter_aaaa(&config, true));
        assert!(effective_filter_aaaa(&config, false));

        config.dns.filter_aaaa = true;
        assert!(effective_filter_aaaa(&config, true));
    }

    #[tokio::test]
    async fn clears_persisted_dns_cache_on_startup() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("dns.toml");
        std::fs::write(&path, "version = 1\nentries = []\n").unwrap();
        let mut config = sample_config();
        config.dns.mode = DnsMode::Server;
        config.dns.cache_file = Some(path.display().to_string());

        let cache = load_dns_cache(&config, &DomainPatterns::default(), "test:8443").unwrap();
        assert!(cache.lookup("example.com", 1).is_none());
        assert!(!path.exists(), "启动时应删除磁盘上的旧 DNS 缓存文件");
    }

    #[test]
    fn loads_dns_cache_in_server_mode() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("dns.toml");
        let mut config = sample_config();
        config.dns.mode = DnsMode::Server;
        config.dns.cache_file = Some(path.display().to_string());

        let cache = load_dns_cache(&config, &DomainPatterns::default(), "test:8443").unwrap();
        assert_eq!(cache.path(), Some(path.as_path()));
    }

    use loach_common::{codec::TunnelCodec, protocol::Message};
    use tokio_util::codec::Framed;

    /// 构造一条测试用隧道，返回 (隧道, 对端服务端)。
    async fn test_tunnel() -> (Tunnel<tokio::io::DuplexStream>, tokio::io::DuplexStream) {
        let authenticator = Authenticator::new("secret").unwrap();
        let target = TargetAddr::from(SocketAddr::from(([127, 0, 0, 1], 443)));
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let tunnel = Tunnel::open(client_io, target, &authenticator)
            .await
            .unwrap();
        (tunnel, server_io)
    }

    /// 读取握手帧并返回带帧的服务端。
    async fn read_handshake(
        server_io: tokio::io::DuplexStream,
    ) -> Framed<tokio::io::DuplexStream, TunnelCodec> {
        let mut framed = Framed::new(server_io, TunnelCodec::new());
        match framed.next().await.unwrap().unwrap() {
            Message::Handshake(_) => {}
            other => panic!("expected handshake, got {other:?}"),
        }
        framed
    }

    #[tokio::test]
    async fn late_first_packet_switches_excluded_domain_to_direct() {
        let target = TargetAddr::from(SocketAddr::from(([127, 0, 0, 1], 443)));
        let (tunnel, server_io) = test_tunnel().await;
        let server = tokio::spawn(async move {
            let mut framed = read_handshake(server_io).await;
            // 切换到直连前，客户端必须关闭隧道写方向，让服务端读到 EOF
            // 并放弃仍在进行的目标连接。
            match timeout(Duration::from_secs(1), framed.next()).await {
                Ok(None) => {}
                other => panic!("expected tunnel EOF after switching to direct, got {other:?}"),
            }
        });

        let (mut app, local) = tokio::io::duplex(64 * 1024);
        let domains = DomainPatterns::parse(&["*.deepseek.com".to_owned()]).unwrap();
        let relay =
            tokio::spawn(async move { relay_tunneled(local, tunnel, &target, &domains).await });

        tokio::time::sleep(Duration::from_millis(20)).await;
        let request = b"GET / HTTP/1.1\r\nHost: api.deepseek.com\r\n\r\n";
        app.write_all(request).await.unwrap();

        match timeout(Duration::from_secs(1), relay)
            .await
            .expect("relay should decide promptly")
            .unwrap()
        {
            TunnelOutcome::SwitchToDirect {
                pending, domain, ..
            } => {
                assert_eq!(domain, "api.deepseek.com");
                assert_eq!(pending, request);
            }
            TunnelOutcome::Finished(result) => {
                panic!("expected direct switch, relay finished with {result:?}")
            }
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn server_first_traffic_stays_on_tunnel() {
        let target = TargetAddr::from(SocketAddr::from(([127, 0, 0, 1], 443)));
        let (tunnel, server_io) = test_tunnel().await;
        let server = tokio::spawn(async move {
            let mut framed = read_handshake(server_io).await;
            framed
                .send(Message::Data(Bytes::from_static(b"220 ready\r\n")))
                .await
                .unwrap();
            while let Some(Ok(frame)) = framed.next().await {
                match frame {
                    Message::Data(payload) => {
                        framed.send(Message::Data(payload)).await.unwrap();
                    }
                    Message::Close => {
                        framed.send(Message::Close).await.unwrap();
                        break;
                    }
                    _ => {}
                }
            }
        });

        let (mut app, local) = tokio::io::duplex(64 * 1024);
        let domains = DomainPatterns::parse(&["*.deepseek.com".to_owned()]).unwrap();
        let relay =
            tokio::spawn(async move { relay_tunneled(local, tunnel, &target, &domains).await });

        // 先收到服务端问候，确保 server_spoke 已置位。
        let mut greeting = [0u8; 11];
        app.read_exact(&mut greeting).await.unwrap();
        assert_eq!(&greeting, b"220 ready\r\n");

        // 之后的请求即使命中排除域名也不能再切换。
        let request = b"GET / HTTP/1.1\r\nHost: api.deepseek.com\r\n\r\n";
        app.write_all(request).await.unwrap();
        let mut echoed = vec![0u8; request.len()];
        app.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, request);

        app.shutdown().await.unwrap();
        match timeout(Duration::from_secs(1), relay)
            .await
            .expect("relay should finish")
            .unwrap()
        {
            TunnelOutcome::Finished(result) => result.unwrap(),
            TunnelOutcome::SwitchToDirect { .. } => {
                panic!("server-first session must stay on the tunnel")
            }
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn non_excluded_domain_keeps_tunnel_forwarding() {
        let target = TargetAddr::from(SocketAddr::from(([127, 0, 0, 1], 443)));
        let (tunnel, server_io) = test_tunnel().await;
        let server = tokio::spawn(async move {
            let mut framed = read_handshake(server_io).await;
            while let Some(Ok(frame)) = framed.next().await {
                match frame {
                    Message::Data(payload) => {
                        framed.send(Message::Data(payload)).await.unwrap();
                    }
                    Message::Close => {
                        framed.send(Message::Close).await.unwrap();
                        break;
                    }
                    _ => {}
                }
            }
        });

        let (mut app, local) = tokio::io::duplex(64 * 1024);
        let domains = DomainPatterns::parse(&["*.deepseek.com".to_owned()]).unwrap();
        let relay =
            tokio::spawn(async move { relay_tunneled(local, tunnel, &target, &domains).await });

        let request = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        app.write_all(request).await.unwrap();
        let mut echoed = vec![0u8; request.len()];
        app.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, request);

        app.shutdown().await.unwrap();
        match timeout(Duration::from_secs(1), relay)
            .await
            .expect("relay should finish")
            .unwrap()
        {
            TunnelOutcome::Finished(result) => result.unwrap(),
            TunnelOutcome::SwitchToDirect { .. } => {
                panic!("non-excluded domain must stay on the tunnel")
            }
        }
        server.await.unwrap();
    }
}
