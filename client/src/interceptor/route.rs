//! TUN 路由管理。
//!
//! 将配置中的 `route.cidrs` 指向 TUN 设备，并在退出时清理。
//! 由于客户端会按连接向服务端发起 TCP 连接，默认路由场景下必须先把
//! 服务端地址用一条更具体的路由排除在 TUN 之外，否则会形成流量回环。
//!
//! 自动路由在 Linux（`ip` 命令）与 Windows（PowerShell 的 `NetRoute`
//! cmdlets）上实现，其他平台只给出提示。
//!
//! Windows 下路由通过 `New-NetRoute` 写入 ActiveStore（不会持久化到注册表），
//! 度量固定为 0 以优先于物理默认路由；退出时按「前缀 + 接口 + 下一跳」删除
//! 本次添加的路由。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::config::ClientConfig;
#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::sync::{Arc, Mutex};
#[cfg(target_os = "linux")]
use tracing::error;
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
use tracing::warn;
#[cfg(any(target_os = "linux", target_os = "windows"))]
use tracing::{debug, info, warn};

#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::process::Command;

#[cfg(any(target_os = "linux", target_os = "windows"))]
use anyhow::{Context, Result, bail};

#[cfg(any(target_os = "linux", target_os = "windows"))]
use crate::config::{DnsMode, parse_cidr};

/// 本程序安装路由时使用的 RTPROTO 编号。
///
/// 用独立协议号标记 loach 安装的路由：启动时可按协议号清理上次异常退出
/// （如被 `SIGKILL`、进程崩溃）遗留的路由，既不会误删其他程序的路由，也不会
/// 因为残留路由让 `ip route add` 报 `RTNETLINK answers: File exists`。
#[cfg(target_os = "linux")]
const ROUTE_PROTOCOL: &str = "66";

/// 路由守卫：在 Drop 时删除本次安装的路由。
#[cfg(target_os = "linux")]
pub(super) struct RouteGuard {
    entries: Vec<RouteEntry>,
    device: String,
    runner: Box<dyn RouteRunner>,
}

#[cfg(target_os = "windows")]
pub(super) struct RouteGuard {
    routes: Vec<WindowsRoute>,
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub(super) struct RouteGuard;

/// 路由安装结果。
pub(super) struct InstalledRoutes {
    /// 保持本次安装的路由生命周期；Drop 时删除。
    pub(super) guard: RouteGuard,
    /// 运行期为 DNS 解析出的直连域名地址动态添加绕过路由。
    pub(super) direct: DirectRoutes,
    /// 可在物理网卡上直接使用的上游 DNS（地址 + 网卡名）。
    ///
    /// 必须在安装 TUN 路由之前采集；为空表示无法直接查询，调用方会
    /// 回退到经服务端解析。
    pub(super) dns_upstreams: Vec<(IpAddr, String)>,
    /// TUN 是否具备可用的 IPv6 地址。
    ///
    /// 为 `false` 时 IPv6 流量不会进入 TUN，调用方应过滤 AAAA 查询，
    /// 否则应用可能直接使用物理 IPv6 绕过代理。
    pub(super) ipv6_ready: bool,
}

#[cfg(target_os = "linux")]
struct RouteEntry {
    prefix: String,
    family: Family,
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
impl Family {
    fn of_cidr(cidr: &str) -> Self {
        if cidr.contains(':') {
            Family::V6
        } else {
            Family::V4
        }
    }

    fn of_ip(ip: IpAddr) -> Self {
        if ip.is_ipv6() { Family::V6 } else { Family::V4 }
    }
}

/// 安装配置中的路由。
///
/// `server_addrs` 是服务端解析得到的地址，用于避免流量回环；
/// `direct_addrs` 是直连域名在本地解析出的地址，需要绕过 TUN。
pub(super) fn install(
    config: &ClientConfig,
    device_name: &str,
    server_addrs: &[IpAddr],
    direct_addrs: &[IpAddr],
) -> InstalledRoutes {
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    if config.route.cidrs.iter().any(|cidr| cidr == "::/0") {
        warn!(
            "route.cidrs 包含 ::/0：链路本地（fe80::/10）与组播（ff00::/8）也会被路由进 TUN，\
             可能影响邻居发现与 mDNS；建议改用 2000::/3 与 fc00::/7"
        );
    }

    #[cfg(target_os = "linux")]
    {
        install_linux(config, device_name, server_addrs, direct_addrs)
    }

    #[cfg(target_os = "windows")]
    {
        install_windows(config, device_name, server_addrs, direct_addrs)
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        if !config.route.cidrs.is_empty() {
            warn!(
                device = %device_name,
                routes = ?config.route.cidrs,
                "自动路由目前仅支持 Linux 与 Windows，请手动将上述网段路由到 TUN 设备，\
                 并确保服务端地址与直连域名地址不经过 TUN（否则会形成流量回环或代理直连域名）"
            );
        }
        if config.tun.ipv6_address.is_some() {
            warn!(
                device = %device_name,
                "自动配置 TUN IPv6 地址目前仅支持 Linux 与 Windows，请手动为 TUN 设备添加 IPv6 地址"
            );
        }
        let _ = server_addrs;
        let _ = direct_addrs;
        InstalledRoutes {
            guard: RouteGuard,
            direct: DirectRoutes,
            dns_upstreams: Vec::new(),
            // 非 Linux/Windows 平台需要手动配置 IPv6 地址；按配置判断。
            ipv6_ready: config.tun.ipv6_address.is_some()
                || parse_cidr(&config.tun.address)
                    .map(|(address, _)| address.is_ipv6())
                    .unwrap_or(false),
        }
    }
}

/// 运行期直连路由：为查询时解析出的域名地址添加绕过 TUN 的主机路由。
///
/// 启动时只能解析配置域名本身，`*.example.com` 的任意子域名地址无法预知；
/// 客户端在 DNS 查询时拿到结果后，通过这里为地址动态添加 `/32` 或 `/128`
/// 路由，使后续 TCP/UDP/ICMP 流量直接从物理网卡发出。
#[cfg(target_os = "linux")]
#[derive(Clone)]
pub(super) struct DirectRoutes {
    inner: Arc<Mutex<RuntimeRoutes>>,
}

#[cfg(target_os = "linux")]
struct RuntimeRoutes {
    physical_v4: Option<CurrentRoute>,
    physical_v6: Option<CurrentRoute>,
    /// `route.cidrs`：只有会被送进 TUN 的地址才需要绕过路由。
    covered: Vec<String>,
    server_addrs: Vec<IpAddr>,
    /// 启动时已添加过绕过路由的地址，避免重复添加与重复删除。
    direct_addrs: Vec<IpAddr>,
    added: Vec<RouteEntry>,
    runner: Box<dyn HostRouteRunner>,
}

#[cfg(target_os = "linux")]
impl DirectRoutes {
    fn new(
        physical_v4: Option<CurrentRoute>,
        physical_v6: Option<CurrentRoute>,
        covered: Vec<String>,
        server_addrs: &[IpAddr],
        direct_addrs: &[IpAddr],
    ) -> Self {
        Self {
            inner: Arc::new(Mutex::new(RuntimeRoutes {
                physical_v4,
                physical_v6,
                covered,
                server_addrs: server_addrs.to_vec(),
                direct_addrs: direct_addrs.to_vec(),
                added: Vec::new(),
                runner: Box::new(SystemHostRouteRunner),
            })),
        }
    }

    #[cfg(test)]
    fn with_runner(
        physical_v4: Option<CurrentRoute>,
        covered: Vec<String>,
        direct_addrs: &[IpAddr],
        runner: Box<dyn HostRouteRunner>,
    ) -> Self {
        Self {
            inner: Arc::new(Mutex::new(RuntimeRoutes {
                physical_v4,
                physical_v6: None,
                covered,
                server_addrs: Vec::new(),
                direct_addrs: direct_addrs.to_vec(),
                added: Vec::new(),
                runner,
            })),
        }
    }

    /// 为直连域名解析出的地址添加绕过 TUN 的主机路由。
    ///
    /// 返回 `true` 表示该地址已具备绕过路由（新增或已存在）。
    pub(super) fn add_host(&self, addr: IpAddr) -> bool {
        let Ok(mut state) = self.inner.lock() else {
            return false;
        };
        if state.server_addrs.contains(&addr) || state.direct_addrs.contains(&addr) {
            return false;
        }
        if !is_covered_by(&state.covered, addr) {
            // 该地址本来就不会进入 TUN，无需添加路由。
            return false;
        }
        let physical = match addr {
            IpAddr::V4(_) => state.physical_v4.clone(),
            IpAddr::V6(_) => state.physical_v6.clone(),
        };
        let Some(physical) = physical else {
            debug!(%addr, "没有可用的物理路由，无法为直连域名地址添加绕过路由");
            return false;
        };
        let prefix = host_prefix(addr);
        if state.added.iter().any(|entry| entry.prefix == prefix) {
            return true;
        }
        match state.runner.add(&prefix, &physical) {
            Ok(()) => {
                info!(%addr, "已为直连域名地址添加绕过 TUN 的路由");
                state.added.push(RouteEntry {
                    prefix,
                    family: Family::of_ip(addr),
                });
                true
            }
            Err(error) => {
                warn!(%addr, %error, "无法为直连域名地址添加绕过路由");
                false
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for RuntimeRoutes {
    fn drop(&mut self) {
        for entry in self.added.iter().rev() {
            match self.runner.remove(&entry.prefix, entry.family) {
                Ok(()) => debug!(route = %entry.prefix, "已删除直连域名路由"),
                Err(error) => warn!(
                    route = %entry.prefix,
                    %error,
                    "删除直连域名路由失败"
                ),
            }
        }
    }
}

/// 添加/删除主机路由的抽象，便于在单元测试中注入假实现。
#[cfg(target_os = "linux")]
trait HostRouteRunner: Send {
    fn add(&mut self, prefix: &str, physical: &CurrentRoute) -> Result<()>;
    fn remove(&mut self, prefix: &str, family: Family) -> Result<()>;
}

#[cfg(target_os = "linux")]
struct SystemHostRouteRunner;

#[cfg(target_os = "linux")]
impl HostRouteRunner for SystemHostRouteRunner {
    fn add(&mut self, prefix: &str, physical: &CurrentRoute) -> Result<()> {
        let family = Family::of_cidr(prefix);
        let args = route_args(
            "replace",
            prefix,
            physical.gateway,
            physical.device.as_deref(),
        );
        let output = SystemRouteRunner.run(family, &args)?;
        if !output.success {
            bail!(
                "`{}` failed: {}",
                describe_command(family, &args),
                output.stderr
            );
        }
        Ok(())
    }

    fn remove(&mut self, prefix: &str, family: Family) -> Result<()> {
        let args = vec!["route".to_owned(), "del".to_owned(), prefix.to_owned()];
        let output = SystemRouteRunner.run(family, &args)?;
        if !output.success {
            bail!(
                "`{}` failed: {}",
                describe_command(family, &args),
                output.stderr
            );
        }
        Ok(())
    }
}

/// Windows 下的运行期直连路由。
#[cfg(target_os = "windows")]
#[derive(Clone)]
pub(super) struct DirectRoutes {
    inner: Arc<Mutex<RuntimeRoutes>>,
}

#[cfg(target_os = "windows")]
struct RuntimeRoutes {
    physical_v4: Option<WindowsNextHop>,
    physical_v6: Option<WindowsNextHop>,
    covered: Vec<String>,
    server_addrs: Vec<IpAddr>,
    direct_addrs: Vec<IpAddr>,
    added: Vec<WindowsRoute>,
}

#[cfg(target_os = "windows")]
impl DirectRoutes {
    fn new(
        physical_v4: Option<WindowsNextHop>,
        physical_v6: Option<WindowsNextHop>,
        covered: Vec<String>,
        server_addrs: &[IpAddr],
        direct_addrs: &[IpAddr],
    ) -> Self {
        Self {
            inner: Arc::new(Mutex::new(RuntimeRoutes {
                physical_v4,
                physical_v6,
                covered,
                server_addrs: server_addrs.to_vec(),
                direct_addrs: direct_addrs.to_vec(),
                added: Vec::new(),
            })),
        }
    }

    /// 为直连域名解析出的地址添加绕过 TUN 的主机路由。
    pub(super) fn add_host(&self, addr: IpAddr) -> bool {
        let Ok(mut state) = self.inner.lock() else {
            return false;
        };
        if state.server_addrs.contains(&addr) || state.direct_addrs.contains(&addr) {
            return false;
        }
        if !is_covered_by(&state.covered, addr) {
            return false;
        }
        let physical = match addr {
            IpAddr::V4(_) => state.physical_v4,
            IpAddr::V6(_) => state.physical_v6,
        };
        let Some(physical) = physical else {
            debug!(%addr, "没有可用的物理路由，无法为直连域名地址添加绕过路由");
            return false;
        };
        let prefix = host_prefix(addr);
        if state.added.iter().any(|route| route.prefix == prefix) {
            return true;
        }
        let route = WindowsRoute {
            family: Family::of_ip(addr),
            prefix,
            interface_index: physical.interface_index,
            next_hop: physical.next_hop,
        };
        match windows_route_exists(&route) {
            Ok(true) => {
                debug!(%addr, "直连域名地址的绕过路由已存在");
                return true;
            }
            Ok(false) => {}
            Err(error) => debug!(%addr, %error, "无法查询现有路由，直接添加"),
        }
        match windows_add_route(&route) {
            Ok(()) => {
                info!(%addr, "已为直连域名地址添加绕过 TUN 的路由");
                state.added.push(route);
                true
            }
            Err(error) => {
                warn!(%addr, %error, "无法为直连域名地址添加绕过路由");
                false
            }
        }
    }
}

#[cfg(target_os = "windows")]
impl Drop for RuntimeRoutes {
    fn drop(&mut self) {
        for route in self.added.iter().rev() {
            match windows_remove_route(route) {
                Ok(()) => debug!(route = %route.prefix, "已删除直连域名路由"),
                Err(error) => warn!(route = %route.prefix, %error, "删除直连域名路由失败"),
            }
        }
    }
}

/// 无法自动维护路由的平台：运行期直连路由不可用。
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
#[derive(Clone, Copy, Default)]
pub(super) struct DirectRoutes;

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
impl DirectRoutes {
    pub(super) fn add_host(&self, _addr: IpAddr) -> bool {
        false
    }
}

/// `tun.address` 本身是否为 IPv6；此时 TUN 创建时已配置 IPv6 地址。
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn primary_tun_is_ipv6(config: &ClientConfig) -> bool {
    parse_cidr(&config.tun.address)
        .map(|(address, _)| address.is_ipv6())
        .unwrap_or(false)
}

/// 判断某个网段是否可以安装到 TUN：IPv6 需要 TUN 上存在可用的 IPv6 地址。
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn family_ready(cidr: &str, ipv6_ready: bool) -> bool {
    Family::of_cidr(cidr) != Family::V6 || ipv6_ready
}

/// 为 TUN 设备配置 `tun.ipv6_address`；返回 IPv6 是否可用于自动路由。
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn configure_ipv6(config: &ClientConfig, device_name: &str) -> bool {
    let Some(cidr) = config.tun.ipv6_address.as_deref() else {
        return false;
    };
    match configure_ipv6_address(device_name, cidr) {
        Ok(()) => {
            info!(device = %device_name, address = %cidr, "已配置 TUN IPv6 地址");
            true
        }
        Err(error) => {
            warn!(
                device = %device_name,
                address = %cidr,
                %error,
                "配置 TUN IPv6 地址失败，将跳过 IPv6 自动路由"
            );
            false
        }
    }
}

#[cfg(target_os = "linux")]
fn configure_ipv6_address(device_name: &str, cidr: &str) -> Result<()> {
    // `nodad` 跳过重复地址检测，否则地址会先处于 tentative 状态，
    // 应用在这段时间内无法把它作为源地址，连接会失败。
    let output = Command::new("ip")
        .args(["-6", "addr", "replace", cidr, "dev", device_name, "nodad"])
        // 固定英文输出，便于日志排查。
        .env("LC_ALL", "C")
        .output()
        .context("failed to run `ip -6 addr replace`")?;
    if !output.status.success() {
        bail!(
            "`ip -6 addr replace {cidr} dev {device_name} nodad` failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn configure_ipv6_address(device_name: &str, cidr: &str) -> Result<()> {
    let (address, prefix) = parse_cidr(cidr)?;
    let script = r#"
$existing = Get-NetIPAddress -InterfaceAlias $env:LOACH_ADAPTER -IPAddress $env:LOACH_ADDRESS -AddressFamily IPv6 -ErrorAction SilentlyContinue
if ($null -eq $existing) {
    New-NetIPAddress -InterfaceAlias $env:LOACH_ADAPTER -IPAddress $env:LOACH_ADDRESS -PrefixLength $env:LOACH_PREFIX -AddressFamily IPv6 -ErrorAction Stop | Out-Null
}
"#;
    powershell_checked(
        script,
        &[
            ("LOACH_ADAPTER", device_name.to_owned()),
            ("LOACH_ADDRESS", address.to_string()),
            ("LOACH_PREFIX", prefix.to_string()),
        ],
        "New-NetIPAddress",
    )?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn install_linux(
    config: &ClientConfig,
    device_name: &str,
    server_addrs: &[IpAddr],
    direct_addrs: &[IpAddr],
) -> InstalledRoutes {
    let mut guard = RouteGuard::new(device_name.to_owned());
    let ipv6_ready = configure_ipv6(config, device_name) || primary_tun_is_ipv6(config);

    // 必须在添加任何 TUN 路由之前采集：之后 `ip route get` 会看到指向
    // TUN 的路由，拿不到物理网卡与下一跳。
    let physical_v4 = physical_route(Family::V4, server_addrs);
    let physical_v6 = physical_route(Family::V6, server_addrs);
    let dns_upstreams = physical_dns_upstreams();
    let direct = DirectRoutes::new(
        physical_v4,
        physical_v6,
        config.route.cidrs.clone(),
        server_addrs,
        direct_addrs,
    );

    if config.route.cidrs.is_empty() {
        debug!("route.cidrs 为空，跳过自动路由");
        return InstalledRoutes {
            guard,
            direct,
            dns_upstreams,
            ipv6_ready,
        };
    }

    // 上次异常退出可能留下本次要安装的路由；先清掉带本程序协议号的残留，
    // 否则 `ip route add` 会报 `File exists`，并导致后续路由全部被跳过。
    guard.flush_stale_routes();

    // 1. exclude 网段：用更具体的路由把它们排除在 TUN 之外。
    install_exclude_routes(&mut guard, &config.route.cidrs, &config.route.exclude);

    // 2. 找出会被路由进 TUN 的服务端地址，并先用更具体的路由把它们排除出去。
    let mut covered_server_addrs: Vec<IpAddr> = Vec::new();
    for cidr in &config.route.cidrs {
        let (network, prefix) = match parse_cidr(cidr) {
            Ok(parsed) => parsed,
            Err(error) => {
                warn!(%cidr, %error, "忽略无效路由");
                continue;
            }
        };
        for addr in server_addrs {
            if cidr_contains(network, prefix, *addr) && !covered_server_addrs.contains(addr) {
                covered_server_addrs.push(*addr);
            }
        }
    }

    for addr in &covered_server_addrs {
        match current_route(*addr) {
            Ok(route) if route.is_local() => {
                warn!(
                    %addr,
                    "服务端与本机在同一台机器上：服务端自身的出站连接也会经过 TUN \
                     路由，访问外部目标时会形成流量回环（服务端不断接受连接，最终报 \
                     `Too many open files`）。建议将服务端部署在其他主机上"
                );
            }
            Ok(route) => {
                if let Err(error) = guard.add_host_exception(*addr, &route) {
                    error!(
                        %addr,
                        %error,
                        "无法添加服务端排除路由，跳过自动路由以避免流量回环"
                    );
                    return InstalledRoutes {
                        guard,
                        direct,
                        dns_upstreams,
                        ipv6_ready,
                    };
                }
            }
            Err(error) => {
                error!(
                    %addr,
                    %error,
                    "无法查询服务端当前路由，跳过自动路由以避免流量回环"
                );
                return InstalledRoutes {
                    guard,
                    direct,
                    dns_upstreams,
                    ipv6_ready,
                };
            }
        }
    }

    // 3. 直连域名：为启动时本地解析出的地址添加绕过 TUN 的主机路由。
    install_direct_routes(
        &mut guard,
        &config.route.cidrs,
        direct_addrs,
        &covered_server_addrs,
    );

    // 4. DNS 解析位置：
    //    - client：让 DNS 查询绕过 TUN，由本地解析器直接访问 DNS 服务器；
    //    - server：把 DNS 服务器路由进 TUN，由客户端拦截后交给服务端解析。
    match config.dns.mode {
        DnsMode::Client => {
            install_dns_bypass_routes(&mut guard, &config.route.cidrs, &covered_server_addrs)
        }
        DnsMode::Server => install_dns_capture_routes(&mut guard, server_addrs, ipv6_ready),
    }

    // 5. 安装 TUN 路由；被 exclude 完全覆盖的网段不添加。
    for cidr in &config.route.cidrs {
        for route in expand_default_route(cidr) {
            let Some(route) = normalized_cidr(&route) else {
                continue;
            };
            if !family_ready(&route, ipv6_ready) {
                debug!(route = %route, "未配置可用的 tun.ipv6_address，跳过 IPv6 TUN 路由");
                continue;
            }
            if is_route_excluded(&route, &config.route.exclude) {
                debug!(route = %route, "该网段已在 exclude 中，跳过 TUN 路由");
                continue;
            }
            if let Err(error) = guard.add_tun_route(&route) {
                warn!(route = %route, %error, "添加路由失败");
            }
        }
    }

    info!(
        device = %device_name,
        count = guard.entries.len(),
        "已安装 TUN 路由"
    );
    InstalledRoutes {
        guard,
        direct,
        dns_upstreams,
        ipv6_ready,
    }
}

/// 找出某个地址族使用的物理默认路由。
///
/// 依次尝试服务端地址、系统 DNS 服务器与一个公共探测地址；优先返回带网关
/// 的路由，这样为运行期解析出的直连地址添加主机路由时能沿用正确的下一跳。
#[cfg(target_os = "linux")]
fn physical_route(family: Family, server_addrs: &[IpAddr]) -> Option<CurrentRoute> {
    let dns_servers = loach_common::dns::system_nameservers();
    let probe = match family {
        Family::V4 => IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        Family::V6 => "2606:4700:4700::1111".parse::<IpAddr>().ok()?,
    };

    let mut fallback = None;
    for addr in server_addrs
        .iter()
        .chain(dns_servers.iter())
        .copied()
        .chain(std::iter::once(probe))
    {
        if Family::of_ip(addr) != family {
            continue;
        }
        let Ok(route) = current_route(addr) else {
            continue;
        };
        if route.is_local() || route.device.as_deref().is_none_or(|device| device == "lo") {
            continue;
        }
        if route.gateway.is_some() {
            return Some(route);
        }
        fallback.get_or_insert(route);
    }
    fallback
}

/// 采集可以在物理网卡上直接查询的上游 DNS。
///
/// 必须在安装 TUN 路由之前调用：`dns.mode = "server"` 之后 DNS 服务器
/// 已被路由进 TUN，`ip route get` 只会返回 TUN 网卡。跳过本机、链路本地
/// 和建议地址，它们无法通过物理网卡直接访问。
#[cfg(target_os = "linux")]
fn physical_dns_upstreams() -> Vec<(IpAddr, String)> {
    let mut upstreams = Vec::new();
    for addr in loach_common::dns::system_nameservers() {
        if addr.is_loopback() || addr.is_unspecified() || is_link_local(addr) {
            continue;
        }
        if upstreams.iter().any(|(server, _)| *server == addr) {
            continue;
        }
        match current_route(addr) {
            Ok(route) if !route.is_local() => {
                if let Some(device) = route.device.filter(|device| device != "lo") {
                    upstreams.push((addr, device));
                }
            }
            Ok(_) => debug!(%addr, "跳过本机 DNS 服务器，无法通过物理网卡直接查询"),
            Err(error) => debug!(%addr, %error, "无法查询 DNS 服务器路由，跳过"),
        }
    }
    upstreams
}

#[cfg(target_os = "linux")]
fn install_exclude_routes(guard: &mut RouteGuard, cidrs: &[String], excludes: &[String]) {
    for cidr in excludes {
        let (network, prefix) = match parse_cidr(cidr) {
            Ok(parsed) => parsed,
            Err(error) => {
                warn!(%cidr, %error, "忽略无效的 exclude 网段");
                continue;
            }
        };

        // 与代理网段没有交集时，这些地址本来就不会进入 TUN，无需添加路由。
        let overlaps = cidrs.iter().any(|proxy| match parse_cidr(proxy) {
            Ok((proxy_network, proxy_prefix)) => {
                cidr_overlaps(proxy_network, proxy_prefix, network, prefix)
            }
            Err(_) => false,
        });
        if !overlaps {
            debug!(%cidr, "exclude 网段与代理网段无交集，跳过");
            continue;
        }

        match current_route(network) {
            Ok(route) if route.is_local() => {
                debug!(%cidr, "exclude 网段属于本机路由，无需添加绕过路由");
            }
            Ok(route) => {
                if let Err(error) = guard.add_bypass_route(cidr, Family::of_cidr(cidr), &route) {
                    warn!(%cidr, %error, "无法为 exclude 网段添加绕过路由");
                }
            }
            Err(error) => warn!(%cidr, %error, "无法查询 exclude 网段路由"),
        }
    }
}

/// 为直连域名解析出的地址添加绕过 TUN 的主机路由。
///
/// 只有会落进 `route.cidrs`（即本来会被送进 TUN）的地址才需要处理；
/// 与服务端地址重合时跳过，避免重复添加与删除。
#[cfg(target_os = "linux")]
fn install_direct_routes(
    guard: &mut RouteGuard,
    cidrs: &[String],
    direct_addrs: &[IpAddr],
    covered_server_addrs: &[IpAddr],
) {
    for addr in direct_addrs {
        if covered_server_addrs.contains(addr) {
            continue;
        }
        if !is_covered_by(cidrs, *addr) {
            debug!(%addr, "直连域名地址不在代理网段内，无需添加绕过路由");
            continue;
        }
        match current_route(*addr) {
            Ok(route) if route.is_local() => {
                debug!(%addr, "直连域名解析到本机地址，无需添加绕过路由");
            }
            Ok(route) => match guard.add_host_exception(*addr, &route) {
                Ok(()) => info!(%addr, "已为直连域名地址添加绕过 TUN 的路由"),
                Err(error) => warn!(%addr, %error, "无法为直连域名地址添加绕过路由"),
            },
            Err(error) => warn!(%addr, %error, "无法查询直连域名地址路由，跳过"),
        }
    }
}

/// 本地解析模式：为 DNS 服务器添加绕过 TUN 的路由。
///
/// 当前用户态协议栈只代理 TCP，发往外部 DNS 的 UDP 查询会被直接丢弃，
/// 解析器只能等到超时/重试结束，表现为 ping、浏览器等访问域名时启动很慢。
#[cfg(target_os = "linux")]
fn install_dns_bypass_routes(
    guard: &mut RouteGuard,
    cidrs: &[String],
    covered_server_addrs: &[IpAddr],
) {
    for addr in dns_servers_to_bypass(cidrs) {
        if covered_server_addrs.contains(&addr) {
            continue;
        }
        match current_route(addr) {
            Ok(route) if route.is_local() => {
                debug!(%addr, "DNS 服务器是本机地址，无需添加绕过路由");
            }
            Ok(route) => match guard.add_host_exception(addr, &route) {
                Ok(()) => info!(%addr, "已为 DNS 服务器添加绕过 TUN 的路由"),
                Err(error) => warn!(
                    %addr,
                    %error,
                    "无法为 DNS 服务器添加绕过路由，域名解析可能变慢"
                ),
            },
            Err(error) => warn!(%addr, %error, "无法查询 DNS 服务器路由，跳过绕过"),
        }
    }
}

/// 服务端解析模式：把 DNS 服务器路由进 TUN，让客户端拦截查询。
#[cfg(target_os = "linux")]
fn install_dns_capture_routes(guard: &mut RouteGuard, server_addrs: &[IpAddr], ipv6_ready: bool) {
    for addr in loach_common::dns::system_nameservers() {
        if addr.is_loopback() || addr.is_unspecified() || is_link_local(addr) {
            debug!(%addr, "跳过本机/链路本地的 DNS 服务器");
            continue;
        }
        if addr.is_ipv6() && !ipv6_ready {
            debug!(%addr, "未配置可用的 tun.ipv6_address，跳过 IPv6 DNS 服务器");
            continue;
        }
        if server_addrs.contains(&addr) {
            debug!(%addr, "DNS 服务器与服务端同地址，保留服务端排除路由");
            continue;
        }
        // 地址可能被配置在本机回环接口上，例如 WSL 的 DNS 隧道会把
        // 10.255.255.254 绑定到 lo。此时内核的 `local` 路由优先于 TUN 路由，
        // 查询根本不会进入 TUN，加路由也没有意义。
        match current_route(addr) {
            Ok(route) if route.is_local() => {
                warn!(
                    %addr,
                    "DNS 服务器是主机本地地址（WSL DNS 隧道常见），查询不会经过 TUN，\
                     dns.mode = \"server\" 对该解析器不生效；请改用外部 DNS 或关闭 WSL DNS 隧道"
                );
                continue;
            }
            Ok(_) => {}
            Err(error) => debug!(%addr, %error, "无法查询 DNS 服务器路由，仍尝试通过 TUN 拦截"),
        }

        let prefix = host_prefix(addr);
        match guard.add_tun_route(&prefix) {
            Ok(()) => debug!(%addr, "已将 DNS 服务器路由到 TUN，查询将由服务端解析"),
            Err(error) => warn!(
                %addr,
                %error,
                "无法把 DNS 服务器路由到 TUN，该服务器的查询仍会直连"
            ),
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn is_link_local(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn host_prefix(addr: IpAddr) -> String {
    match addr {
        IpAddr::V4(_) => format!("{addr}/32"),
        IpAddr::V6(_) => format!("{addr}/128"),
    }
}

/// 找出需要绕过 TUN 的 DNS 服务器地址。
#[cfg(target_os = "linux")]
fn dns_servers_to_bypass(cidrs: &[String]) -> Vec<IpAddr> {
    loach_common::dns::system_nameservers()
        .into_iter()
        .filter(|addr| is_covered_by(cidrs, *addr))
        .collect()
}

/// 判断地址是否会落进 `route.cidrs`（即会被送进 TUN）。
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn is_covered_by(cidrs: &[String], addr: IpAddr) -> bool {
    cidrs.iter().any(|cidr| match parse_cidr(cidr) {
        Ok((network, prefix)) => cidr_contains(network, prefix, addr),
        Err(_) => false,
    })
}

/// 判断网段 `inner` 是否被 `outer` 完全覆盖。
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn cidr_covers(outer: IpAddr, outer_prefix: u8, inner: IpAddr, inner_prefix: u8) -> bool {
    if outer.is_ipv4() != inner.is_ipv4() || outer_prefix > inner_prefix {
        return false;
    }
    match (outer, inner) {
        (IpAddr::V4(outer), IpAddr::V4(inner)) => {
            let mask = u32::from(ipv4_netmask(outer_prefix));
            u32::from(outer) & mask == u32::from(inner) & mask
        }
        (IpAddr::V6(outer), IpAddr::V6(inner)) => {
            let mask = u128::from(ipv6_netmask(outer_prefix));
            u128::from(outer) & mask == u128::from(inner) & mask
        }
        _ => false,
    }
}

/// 判断两个网段是否有交集。
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn cidr_overlaps(a: IpAddr, a_prefix: u8, b: IpAddr, b_prefix: u8) -> bool {
    if a.is_ipv4() != b.is_ipv4() {
        return false;
    }
    if a_prefix <= b_prefix {
        cidr_covers(a, a_prefix, b, b_prefix)
    } else {
        cidr_covers(b, b_prefix, a, a_prefix)
    }
}

/// 判断某条 TUN 路由是否已被 `route.exclude` 完整覆盖。
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn is_route_excluded(route: &str, excludes: &[String]) -> bool {
    let Ok((network, prefix)) = parse_cidr(route) else {
        return false;
    };
    excludes.iter().any(|exclude| match parse_cidr(exclude) {
        Ok((excluded, excluded_prefix)) => cidr_covers(excluded, excluded_prefix, network, prefix),
        Err(_) => false,
    })
}

#[cfg(target_os = "linux")]
impl RouteGuard {
    fn new(device: String) -> Self {
        Self::with_runner(device, Box::new(SystemRouteRunner))
    }

    fn with_runner(device: String, runner: Box<dyn RouteRunner>) -> Self {
        Self {
            entries: Vec::new(),
            device,
            runner,
        }
    }

    /// 清理上次异常退出遗留的路由（只删除带本程序协议号的路由）。
    fn flush_stale_routes(&mut self) {
        for family in [Family::V4, Family::V6] {
            let args = vec![
                "route".to_owned(),
                "flush".to_owned(),
                "proto".to_owned(),
                ROUTE_PROTOCOL.to_owned(),
            ];
            match self.runner.run(family, &args) {
                Ok(output) if output.success => {
                    debug!(?family, "已清理上次异常退出遗留的路由");
                }
                Ok(output) => warn!(
                    ?family,
                    stderr = %output.stderr,
                    "清理遗留路由失败，启动时可能仍会遇到路由已存在"
                ),
                Err(error) => warn!(?family, %error, "无法执行 `ip route flush`"),
            }
        }
    }

    fn add_host_exception(&mut self, addr: IpAddr, current: &CurrentRoute) -> Result<()> {
        let prefix = host_prefix(addr);
        self.add_bypass_route(&prefix, Family::of_ip(addr), current)?;
        debug!(%addr, "已添加绕过 TUN 的主机路由");
        Ok(())
    }

    /// 添加一条指向物理网络（沿用 `current` 的网关/设备）的路由，
    /// 用于把服务端、DNS 或 exclude 网段排除在 TUN 之外。
    fn add_bypass_route(
        &mut self,
        prefix: &str,
        family: Family,
        current: &CurrentRoute,
    ) -> Result<()> {
        self.install_route(prefix, family, current.gateway, current.device.as_deref())
    }

    fn add_tun_route(&mut self, cidr: &str) -> Result<()> {
        let device = self.device.clone();
        self.install_route(cidr, Family::of_cidr(cidr), None, Some(&device))
    }

    /// 幂等地安装一条路由。
    ///
    /// - 该前缀尚未被占用：`ip route add`；
    /// - 已存在指向相同网关/设备的路由（例如上次异常退出的残留）：直接复用；
    /// - 已存在指向其他网关/设备的路由：`ip route replace`，让本次配置生效。
    ///
    /// 复用残留路由不会报 `File exists`，也不会把后续路由安装一并中断。
    fn install_route(
        &mut self,
        prefix: &str,
        family: Family,
        gateway: Option<IpAddr>,
        device: Option<&str>,
    ) -> Result<()> {
        let action = match self.show_exact(family, prefix) {
            Ok(routes) if routes.iter().any(|route| route.matches(gateway, device)) => {
                debug!(route = %prefix, "路由已存在且目标一致，复用现有路由");
                return Ok(());
            }
            Ok(routes) if routes.is_empty() => "add",
            Ok(_) => {
                debug!(route = %prefix, "已有前缀相同但目标不同的路由，改为替换");
                "replace"
            }
            Err(error) => {
                debug!(route = %prefix, %error, "无法查询现有路由，直接添加");
                "add"
            }
        };

        let args = route_args(action, prefix, gateway, device);
        let output = self.runner.run(family, &args)?;
        if !output.success {
            bail!(
                "`{}` failed: {}",
                describe_command(family, &args),
                output.stderr
            );
        }

        self.entries.push(RouteEntry {
            prefix: prefix.to_owned(),
            family,
        });
        Ok(())
    }

    /// 查询前缀完全相同的现有路由。
    fn show_exact(&mut self, family: Family, prefix: &str) -> Result<Vec<ShownRoute>> {
        let args = vec![
            "route".to_owned(),
            "show".to_owned(),
            "exact".to_owned(),
            prefix.to_owned(),
        ];
        let output = self.runner.run(family, &args)?;
        if !output.success {
            bail!(
                "`{}` failed: {}",
                describe_command(family, &args),
                output.stderr
            );
        }
        Ok(output
            .stdout
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(ShownRoute::parse)
            .collect())
    }
}

#[cfg(target_os = "linux")]
impl Drop for RouteGuard {
    fn drop(&mut self) {
        for entry in self.entries.iter().rev() {
            let args = vec!["route".to_owned(), "del".to_owned(), entry.prefix.clone()];

            match self.runner.run(entry.family, &args) {
                Ok(output) if output.success => {
                    debug!(route = %entry.prefix, "已删除路由");
                }
                Ok(output) => warn!(
                    route = %entry.prefix,
                    stderr = %output.stderr,
                    "删除路由失败"
                ),
                Err(error) => warn!(route = %entry.prefix, %error, "无法执行 `ip route del`"),
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
struct CurrentRoute {
    gateway: Option<IpAddr>,
    device: Option<String>,
    local: bool,
}

#[cfg(target_os = "linux")]
impl CurrentRoute {
    fn is_local(&self) -> bool {
        self.local || self.device.as_deref() == Some("lo")
    }
}

#[cfg(target_os = "linux")]
fn current_route(addr: IpAddr) -> Result<CurrentRoute> {
    let mut command = Command::new("ip");
    if addr.is_ipv6() {
        command.arg("-6");
    }
    let output = command
        .args(["route", "get", &addr.to_string()])
        .output()
        .context("failed to run `ip route get`")?;
    if !output.status.success() {
        bail!(
            "`ip route get {addr}` failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let tokens: Vec<&str> = stdout.split_whitespace().collect();
    let mut route = CurrentRoute {
        gateway: None,
        device: None,
        local: tokens.first() == Some(&"local"),
    };
    for (index, token) in tokens.iter().enumerate() {
        match *token {
            "via" => {
                route.gateway = tokens.get(index + 1).and_then(|value| value.parse().ok());
            }
            "dev" => {
                route.device = tokens.get(index + 1).map(|value| (*value).to_owned());
            }
            _ => {}
        }
    }
    Ok(route)
}

/// `ip route show exact` 输出中的一条路由（只关心网关与设备）。
#[cfg(target_os = "linux")]
#[derive(Debug, PartialEq, Eq)]
struct ShownRoute {
    gateway: Option<IpAddr>,
    device: Option<String>,
}

#[cfg(target_os = "linux")]
impl ShownRoute {
    fn parse(line: &str) -> Self {
        let mut gateway = None;
        let mut device = None;
        let mut tokens = line.split_whitespace();
        while let Some(token) = tokens.next() {
            match token {
                "via" => gateway = tokens.next().and_then(|value| value.parse().ok()),
                "dev" => device = tokens.next().map(str::to_owned),
                _ => {}
            }
        }
        Self { gateway, device }
    }

    /// 是否与期望的网关/设备一致（忽略 metric、scope 等无关字段）。
    fn matches(&self, gateway: Option<IpAddr>, device: Option<&str>) -> bool {
        self.gateway == gateway && self.device.as_deref() == device
    }
}

/// 执行 `ip` 命令的结果。
#[cfg(target_os = "linux")]
struct CommandOutput {
    success: bool,
    stdout: String,
    stderr: String,
}

/// 执行 `ip` 命令的抽象，便于在单元测试中注入假实现。
#[cfg(target_os = "linux")]
trait RouteRunner {
    fn run(&mut self, family: Family, args: &[String]) -> Result<CommandOutput>;
}

#[cfg(target_os = "linux")]
struct SystemRouteRunner;

#[cfg(target_os = "linux")]
impl RouteRunner for SystemRouteRunner {
    fn run(&mut self, family: Family, args: &[String]) -> Result<CommandOutput> {
        let mut command = Command::new("ip");
        if family == Family::V6 {
            command.arg("-6");
        }
        command.args(args);
        // 固定英文输出，便于日志排查（不依赖本地化后的错误文案）。
        command.env("LC_ALL", "C");
        let output = command
            .output()
            .with_context(|| format!("failed to run `{}`", describe_command(family, args)))?;
        Ok(CommandOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        })
    }
}

/// 拼出 `ip [-6] route ...` 形式的命令行，用于日志与错误信息。
#[cfg(target_os = "linux")]
fn describe_command(family: Family, args: &[String]) -> String {
    let family = if family == Family::V6 { "-6 " } else { "" };
    format!("ip {family}{}", args.join(" "))
}

/// 构造 `ip route {add|replace} <prefix> [via <gateway>] [dev <device>] proto <id>`。
#[cfg(target_os = "linux")]
fn route_args(
    action: &str,
    prefix: &str,
    gateway: Option<IpAddr>,
    device: Option<&str>,
) -> Vec<String> {
    let mut args = vec!["route".to_owned(), action.to_owned(), prefix.to_owned()];
    if let Some(gateway) = gateway {
        args.push("via".to_owned());
        args.push(gateway.to_string());
    }
    if let Some(device) = device {
        args.push("dev".to_owned());
        args.push(device.to_owned());
    }
    args.push("proto".to_owned());
    args.push(ROUTE_PROTOCOL.to_owned());
    args
}

/// 将默认路由拆成两条 /1 路由，避免覆盖系统原有的默认路由。
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn expand_default_route(cidr: &str) -> Vec<String> {
    match cidr {
        "0.0.0.0/0" => vec!["0.0.0.0/1".to_owned(), "128.0.0.0/1".to_owned()],
        "::/0" => vec!["::/1".to_owned(), "8000::/1".to_owned()],
        _ => vec![cidr.to_owned()],
    }
}

/// 把 CIDR 规范化为网络地址形式（例如 `10.1.2.3/8` → `10.0.0.0/8`）。
///
/// Windows 的 `New-NetRoute -DestinationPrefix` 要求主机位为 0。
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn normalized_cidr(value: &str) -> Option<String> {
    let (address, prefix) = parse_cidr(value).ok()?;
    let network = match address {
        IpAddr::V4(ip) => IpAddr::V4(Ipv4Addr::from(
            u32::from(ip) & u32::from(ipv4_netmask(prefix)),
        )),
        IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from(
            u128::from(ip) & u128::from(ipv6_netmask(prefix)),
        )),
    };
    Some(format!("{network}/{prefix}"))
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn cidr_contains(network: IpAddr, prefix: u8, address: IpAddr) -> bool {
    match (network, address) {
        (IpAddr::V4(network), IpAddr::V4(address)) => {
            let mask = ipv4_netmask(prefix);
            u32::from(network) & u32::from(mask) == u32::from(address) & u32::from(mask)
        }
        (IpAddr::V6(network), IpAddr::V6(address)) => {
            let mask = ipv6_netmask(prefix);
            u128::from(network) & u128::from(mask) == u128::from(address) & u128::from(mask)
        }
        _ => false,
    }
}

/// 由前缀长度生成 IPv4 子网掩码。
pub(super) fn ipv4_netmask(prefix: u8) -> Ipv4Addr {
    let bits = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    };
    Ipv4Addr::from(bits)
}

/// 由前缀长度生成 IPv6 子网掩码。
pub(super) fn ipv6_netmask(prefix: u8) -> Ipv6Addr {
    let bits = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix))
    };
    Ipv6Addr::from(bits)
}

// ===== Windows =====

/// 一条由本程序添加的 Windows 路由。
#[cfg(target_os = "windows")]
#[derive(Debug, Clone, PartialEq, Eq)]
struct WindowsRoute {
    family: Family,
    prefix: String,
    interface_index: u32,
    next_hop: IpAddr,
}

/// `Find-NetRoute` 查到的下一跳信息。
#[cfg(target_os = "windows")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WindowsNextHop {
    interface_index: u32,
    next_hop: IpAddr,
}

/// PowerShell 公共前缀。
///
/// 输出重定向时 Windows PowerShell 默认使用 OEM 代码页，这里强制 UTF-8，
/// 避免中文错误信息变成乱码；`ErrorActionPreference = Stop` 保证失败时
/// 返回非零退出码。
#[cfg(target_os = "windows")]
const POWERSHELL_PREAMBLE: &str = "$OutputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); \
     $ErrorActionPreference = 'Stop'; ";

#[cfg(target_os = "windows")]
struct PowerShellOutput {
    success: bool,
    stdout: String,
    stderr: String,
}

#[cfg(target_os = "windows")]
fn powershell(script: &str, vars: &[(&str, String)]) -> Result<PowerShellOutput> {
    let script = format!("{POWERSHELL_PREAMBLE}{script}");
    let mut command = Command::new("powershell.exe");
    command.args(["-NoProfile", "-NonInteractive", "-Command", &script]);
    for (name, value) in vars {
        command.env(name, value);
    }
    let output = command.output().context("failed to run powershell.exe")?;
    Ok(PowerShellOutput {
        success: output.status.success(),
        stdout: String::from_utf8_lossy(&output.stdout).trim().to_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
    })
}

#[cfg(target_os = "windows")]
fn powershell_checked(script: &str, vars: &[(&str, String)], action: &str) -> Result<String> {
    let output = powershell(script, vars)?;
    if !output.success {
        if output.stderr.is_empty() {
            bail!("{action} failed without output");
        }
        bail!("{action} failed: {}", output.stderr);
    }
    Ok(output.stdout)
}

#[cfg(target_os = "windows")]
fn family_name(family: Family) -> &'static str {
    match family {
        Family::V4 => "IPv4",
        Family::V6 => "IPv6",
    }
}

#[cfg(target_os = "windows")]
fn on_link(family: Family) -> IpAddr {
    match family {
        Family::V4 => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        Family::V6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    }
}

/// 解析 TUN 网卡别名对应的接口索引。
#[cfg(target_os = "windows")]
fn windows_adapter_index(name: &str) -> Result<u32> {
    let output = powershell_checked(
        r#"(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Name -eq $env:LOACH_ADAPTER } | Select-Object -First 1).ifIndex"#,
        &[("LOACH_ADAPTER", name.to_owned())],
        "Get-NetAdapter",
    )?;
    output
        .trim()
        .parse::<u32>()
        .with_context(|| format!("invalid ifIndex for adapter `{name}`"))
}

/// 查询到达指定地址当前使用的接口与下一跳。
#[cfg(target_os = "windows")]
fn windows_find_route(address: IpAddr) -> Result<WindowsNextHop> {
    let output = powershell_checked(
        r#"
$route = Find-NetRoute -RemoteIPAddress $env:LOACH_ADDRESS -ErrorAction Stop |
    Where-Object { $_.DestinationPrefix -ne $null } |
    Select-Object -First 1
if ($null -eq $route) { throw "no route to $env:LOACH_ADDRESS" }
"{0}`t{1}" -f $route.InterfaceIndex, $route.NextHop
"#,
        &[("LOACH_ADDRESS", address.to_string())],
        "Find-NetRoute",
    )?;
    parse_route_lookup(&output, Family::of_ip(address))
}

/// 解析 `Find-NetRoute` 输出的 `接口索引<TAB>下一跳`。
#[cfg(target_os = "windows")]
fn parse_route_lookup(output: &str, family: Family) -> Result<WindowsNextHop> {
    let line = output
        .lines()
        .find(|line| line.contains('\t'))
        .context("empty Find-NetRoute output")?;
    let (index, next_hop) = line
        .split_once('\t')
        .context("invalid Find-NetRoute output")?;
    let interface_index = index
        .trim()
        .parse::<u32>()
        .context("invalid interface index from Find-NetRoute")?;
    let next_hop = next_hop.trim();
    let next_hop = if next_hop.is_empty() {
        on_link(family)
    } else {
        next_hop
            .parse::<IpAddr>()
            .with_context(|| format!("invalid next hop `{next_hop}` from Find-NetRoute"))?
    };
    Ok(WindowsNextHop {
        interface_index,
        next_hop,
    })
}

/// 读取系统中配置的 IPv4/IPv6 DNS 服务器。
#[cfg(target_os = "windows")]
fn windows_dns_servers() -> Vec<IpAddr> {
    let output = match powershell_checked(
        r#"(Get-DnsClientServerAddress -ErrorAction SilentlyContinue).ServerAddresses"#,
        &[],
        "Get-DnsClientServerAddress",
    ) {
        Ok(output) => output,
        Err(error) => {
            debug!(%error, "读取 Windows DNS 配置失败");
            return Vec::new();
        }
    };

    let mut servers = Vec::new();
    for line in output.lines() {
        if let Ok(addr) = line.trim().parse::<IpAddr>() {
            if addr.is_loopback() || addr.is_unspecified() || is_link_local(addr) {
                continue;
            }
            if !servers.contains(&addr) {
                servers.push(addr);
            }
        }
    }
    servers
}

/// 本机回环接口的接口索引，用于识别“已经是本机路由”的地址。
#[cfg(target_os = "windows")]
fn windows_loopback_index() -> Option<u32> {
    let output = powershell_checked(
        r#"(Get-NetIPAddress -IPAddress 127.0.0.1 -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).InterfaceIndex"#,
        &[],
        "Get-NetIPAddress",
    )
    .ok()?;
    output.trim().parse::<u32>().ok()
}

/// 找出某个地址族的物理下一跳，用于运行期添加直连域名路由。
///
/// 必须在安装 TUN 路由之前调用。依次尝试服务端地址、系统 DNS 服务器与
/// 一个公共探测地址，跳过本机回环接口。
#[cfg(target_os = "windows")]
fn windows_physical_next_hop(
    family: Family,
    server_addrs: &[IpAddr],
    dns_servers: &[IpAddr],
    loopback_index: Option<u32>,
) -> Option<WindowsNextHop> {
    let probe = match family {
        Family::V4 => IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        Family::V6 => "2606:4700:4700::1111".parse::<IpAddr>().ok()?,
    };
    for addr in server_addrs
        .iter()
        .chain(dns_servers.iter())
        .copied()
        .chain(std::iter::once(probe))
    {
        if Family::of_ip(addr) != family {
            continue;
        }
        match windows_find_route(addr) {
            Ok(next) if loopback_index != Some(next.interface_index) => return Some(next),
            Ok(_) => continue,
            Err(error) => debug!(%addr, %error, "无法查询物理下一跳"),
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn route_vars(route: &WindowsRoute) -> Vec<(&'static str, String)> {
    vec![
        ("LOACH_PREFIX", route.prefix.clone()),
        ("LOACH_INDEX", route.interface_index.to_string()),
        ("LOACH_NEXTHOP", route.next_hop.to_string()),
        ("LOACH_FAMILY", family_name(route.family).to_owned()),
    ]
}

#[cfg(target_os = "windows")]
fn windows_route_exists(route: &WindowsRoute) -> Result<bool> {
    let output = powershell_checked(
        r#"
$routes = @(Get-NetRoute -DestinationPrefix $env:LOACH_PREFIX -InterfaceIndex $env:LOACH_INDEX -NextHop $env:LOACH_NEXTHOP -AddressFamily $env:LOACH_FAMILY -ErrorAction SilentlyContinue)
if ($routes.Count -gt 0) { 'yes' } else { 'no' }
"#,
        &route_vars(route),
        "Get-NetRoute",
    )?;
    Ok(output.trim() == "yes")
}

#[cfg(target_os = "windows")]
fn windows_add_route(route: &WindowsRoute) -> Result<()> {
    powershell_checked(
        r#"New-NetRoute -DestinationPrefix $env:LOACH_PREFIX -InterfaceIndex $env:LOACH_INDEX -NextHop $env:LOACH_NEXTHOP -AddressFamily $env:LOACH_FAMILY -RouteMetric 0 -PolicyStore ActiveStore -ErrorAction Stop | Out-Null"#,
        &route_vars(route),
        "New-NetRoute",
    )?;
    Ok(())
}

#[cfg(target_os = "windows")]
fn windows_remove_route(route: &WindowsRoute) -> Result<()> {
    powershell_checked(
        r#"Remove-NetRoute -DestinationPrefix $env:LOACH_PREFIX -InterfaceIndex $env:LOACH_INDEX -NextHop $env:LOACH_NEXTHOP -AddressFamily $env:LOACH_FAMILY -PolicyStore ActiveStore -Confirm:$false -ErrorAction Stop | Out-Null"#,
        &route_vars(route),
        "Remove-NetRoute",
    )?;
    Ok(())
}

/// 一次清理某个接口上一批前缀对应的遗留路由。
#[cfg(target_os = "windows")]
fn windows_remove_prefixes(interface_index: u32, prefixes: &[String]) {
    if prefixes.is_empty() {
        return;
    }
    let vars = [
        ("LOACH_INDEX", interface_index.to_string()),
        ("LOACH_PREFIXES", prefixes.join(",")),
    ];
    let script = r#"
$env:LOACH_PREFIXES -split ',' | ForEach-Object {
    $family = if ($_ -match ':') { 'IPv6' } else { 'IPv4' }
    Get-NetRoute -InterfaceIndex $env:LOACH_INDEX -DestinationPrefix $_ -AddressFamily $family -ErrorAction SilentlyContinue |
        Remove-NetRoute -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue
}
"#;
    if let Err(error) = powershell(script, &vars) {
        debug!(%error, "清理遗留 Windows 路由失败");
    }
}

#[cfg(target_os = "windows")]
fn dedup_preserving_order(values: Vec<String>) -> Vec<String> {
    let mut unique: Vec<String> = Vec::new();
    for value in values {
        if !unique.contains(&value) {
            unique.push(value);
        }
    }
    unique
}

#[cfg(target_os = "windows")]
impl RouteGuard {
    fn new() -> Self {
        Self { routes: Vec::new() }
    }

    fn add(&mut self, route: WindowsRoute) {
        match windows_route_exists(&route) {
            Ok(true) => {
                debug!(
                    prefix = %route.prefix,
                    next_hop = %route.next_hop,
                    "路由已存在，复用"
                );
                return;
            }
            Ok(false) => {}
            Err(error) => debug!(
                prefix = %route.prefix,
                %error,
                "无法查询现有路由，直接添加"
            ),
        }

        match windows_add_route(&route) {
            Ok(()) => {
                debug!(
                    prefix = %route.prefix,
                    next_hop = %route.next_hop,
                    interface_index = route.interface_index,
                    "已添加 Windows 路由"
                );
                self.routes.push(route);
            }
            Err(error) => warn!(
                prefix = %route.prefix,
                next_hop = %route.next_hop,
                interface_index = route.interface_index,
                %error,
                "添加 Windows 路由失败（请以管理员身份运行）"
            ),
        }
    }

    fn add_tun(&mut self, prefix: String, family: Family, interface_index: u32) {
        let next_hop = on_link(family);
        self.add(WindowsRoute {
            family,
            prefix,
            interface_index,
            next_hop,
        });
    }

    fn add_bypass(&mut self, prefix: String, family: Family, next: WindowsNextHop) {
        self.add(WindowsRoute {
            family,
            prefix,
            interface_index: next.interface_index,
            next_hop: next.next_hop,
        });
    }
}

#[cfg(target_os = "windows")]
impl Drop for RouteGuard {
    fn drop(&mut self) {
        for route in self.routes.iter().rev() {
            match windows_remove_route(route) {
                Ok(()) => debug!(prefix = %route.prefix, "已删除 Windows 路由"),
                Err(error) => warn!(prefix = %route.prefix, %error, "删除 Windows 路由失败"),
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn install_windows(
    config: &ClientConfig,
    device_name: &str,
    server_addrs: &[IpAddr],
    direct_addrs: &[IpAddr],
) -> InstalledRoutes {
    let mut guard = RouteGuard::new();
    let ipv6_ready = configure_ipv6(config, device_name) || primary_tun_is_ipv6(config);
    let loopback_index = windows_loopback_index();
    let dns_servers = windows_dns_servers();

    // 必须在添加 TUN 路由之前采集物理下一跳，之后 Find-NetRoute 只会
    // 返回指向 TUN 的路由。
    let physical_v4 =
        windows_physical_next_hop(Family::V4, server_addrs, &dns_servers, loopback_index);
    let physical_v6 =
        windows_physical_next_hop(Family::V6, server_addrs, &dns_servers, loopback_index);
    let direct = DirectRoutes::new(
        physical_v4,
        physical_v6,
        config.route.cidrs.clone(),
        server_addrs,
        direct_addrs,
    );

    if config.route.cidrs.is_empty() {
        debug!("route.cidrs 为空，跳过自动路由");
        return InstalledRoutes {
            guard,
            direct,
            dns_upstreams: Vec::new(),
            ipv6_ready,
        };
    }

    let tun_index = match windows_adapter_index(device_name) {
        Ok(index) => index,
        Err(error) => {
            warn!(
                device = %device_name,
                %error,
                "无法找到 TUN 网卡，跳过自动路由（请确认以管理员身份运行）"
            );
            return InstalledRoutes {
                guard,
                direct,
                dns_upstreams: Vec::new(),
                ipv6_ready,
            };
        }
    };

    // 上次异常退出可能留下本次要安装的路由；按「接口 + 前缀」清理，
    // 只动 TUN 网卡上的路由，不影响物理网卡的配置。
    let mut stale_prefixes = vec![
        "0.0.0.0/0".to_owned(),
        "0.0.0.0/1".to_owned(),
        "128.0.0.0/1".to_owned(),
        "::/0".to_owned(),
        "::/1".to_owned(),
        "8000::/1".to_owned(),
    ];
    for cidr in &config.route.cidrs {
        stale_prefixes.extend(expand_default_route(cidr));
    }
    for addr in &dns_servers {
        stale_prefixes.push(host_prefix(*addr));
    }
    windows_remove_prefixes(tun_index, &dedup_preserving_order(stale_prefixes));

    // 1. exclude 网段：用更具体的路由排除在 TUN 之外。
    for cidr in &config.route.exclude {
        let (network, prefix_len) = match parse_cidr(cidr) {
            Ok(parsed) => parsed,
            Err(error) => {
                warn!(%cidr, %error, "忽略无效的 exclude 网段");
                continue;
            }
        };
        let overlaps = config
            .route
            .cidrs
            .iter()
            .any(|proxy| match parse_cidr(proxy) {
                Ok((proxy_network, proxy_prefix)) => {
                    cidr_overlaps(proxy_network, proxy_prefix, network, prefix_len)
                }
                Err(_) => false,
            });
        if !overlaps {
            debug!(%cidr, "exclude 网段与代理网段无交集，跳过");
            continue;
        }
        let Some(prefix) = normalized_cidr(cidr) else {
            continue;
        };
        match windows_find_route(network) {
            Ok(next) if loopback_index == Some(next.interface_index) => {
                debug!(%cidr, "exclude 网段属于本机路由，无需添加绕过路由");
            }
            Ok(next) => guard.add_bypass(prefix, Family::of_ip(network), next),
            Err(error) => warn!(%cidr, %error, "无法查询 exclude 网段路由，跳过"),
        }
    }

    // 2. 服务端地址防回环：只处理会被代理网段覆盖的地址。
    let mut covered_server_addrs: Vec<IpAddr> = Vec::new();
    for addr in server_addrs {
        if !covered_server_addrs.contains(addr) && is_covered_by(&config.route.cidrs, *addr) {
            covered_server_addrs.push(*addr);
        }
    }
    for addr in &covered_server_addrs {
        match windows_find_route(*addr) {
            Ok(next) if loopback_index == Some(next.interface_index) => {
                warn!(
                    %addr,
                    "服务端与本机在同一台机器上：服务端自身的出站连接也会经过 TUN \
                     路由，访问外部目标时会形成流量回环。建议将服务端部署在其他主机上"
                );
            }
            Ok(next) => guard.add_bypass(host_prefix(*addr), Family::of_ip(*addr), next),
            Err(error) => {
                warn!(
                    %addr,
                    %error,
                    "无法查询服务端当前路由，跳过自动路由以避免流量回环"
                );
                return InstalledRoutes {
                    guard,
                    direct,
                    dns_upstreams: Vec::new(),
                    ipv6_ready,
                };
            }
        }
    }

    // 3. 直连域名：为本地解析出的地址添加绕过 TUN 的主机路由。
    for addr in direct_addrs {
        if covered_server_addrs.contains(addr) || !is_covered_by(&config.route.cidrs, *addr) {
            continue;
        }
        match windows_find_route(*addr) {
            Ok(next) if loopback_index == Some(next.interface_index) => {
                debug!(%addr, "直连域名解析到本机地址，无需添加绕过路由");
            }
            Ok(next) => guard.add_bypass(host_prefix(*addr), Family::of_ip(*addr), next),
            Err(error) => warn!(%addr, %error, "无法查询直连域名地址路由，跳过"),
        }
    }

    // 4. DNS 解析位置。
    match config.dns.mode {
        DnsMode::Client => {
            for addr in &dns_servers {
                if covered_server_addrs.contains(addr) || !is_covered_by(&config.route.cidrs, *addr)
                {
                    continue;
                }
                match windows_find_route(*addr) {
                    Ok(next) if loopback_index == Some(next.interface_index) => {
                        debug!(%addr, "DNS 服务器是本机地址，无需添加绕过路由");
                    }
                    Ok(next) => guard.add_bypass(host_prefix(*addr), Family::of_ip(*addr), next),
                    Err(error) => debug!(%addr, %error, "无法查询 DNS 服务器路由，跳过绕过"),
                }
            }
        }
        DnsMode::Server => {
            for addr in &dns_servers {
                if covered_server_addrs.contains(addr) {
                    debug!(%addr, "DNS 服务器与服务端同地址，保留服务端排除路由");
                    continue;
                }
                if addr.is_ipv6() && !ipv6_ready {
                    debug!(%addr, "未配置可用的 tun.ipv6_address，跳过 IPv6 DNS 服务器");
                    continue;
                }
                guard.add_tun(host_prefix(*addr), Family::of_ip(*addr), tun_index);
            }
        }
    }

    // 5. 安装 TUN 路由；被 exclude 完全覆盖的网段不添加。
    for cidr in &config.route.cidrs {
        for route in expand_default_route(cidr) {
            let Some(prefix) = normalized_cidr(&route) else {
                continue;
            };
            let family = Family::of_cidr(&route);
            if !family_ready(&route, ipv6_ready) {
                debug!(%prefix, "未配置可用的 tun.ipv6_address，跳过 IPv6 TUN 路由");
                continue;
            }
            if is_route_excluded(&prefix, &config.route.exclude) {
                debug!(%prefix, "该网段已在 exclude 中，跳过 TUN 路由");
                continue;
            }
            guard.add_tun(prefix, family, tun_index);
        }
    }

    info!(
        device = %device_name,
        count = guard.routes.len(),
        "已安装 TUN 路由"
    );
    InstalledRoutes {
        guard,
        direct,
        dns_upstreams: Vec::new(),
        ipv6_ready,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    use std::{cell::RefCell, rc::Rc};

    #[test]
    fn builds_netmasks_from_prefix_lengths() {
        assert_eq!(ipv4_netmask(0), Ipv4Addr::new(0, 0, 0, 0));
        assert_eq!(ipv4_netmask(24), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(ipv4_netmask(32), Ipv4Addr::new(255, 255, 255, 255));
        assert_eq!(ipv6_netmask(0), Ipv6Addr::UNSPECIFIED);
        assert_eq!(ipv6_netmask(128), Ipv6Addr::from(u128::MAX));
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    #[test]
    fn normalizes_cidrs_to_network_addresses() {
        assert_eq!(normalized_cidr("10.1.2.3/8").as_deref(), Some("10.0.0.0/8"));
        assert_eq!(
            normalized_cidr("192.168.1.5/24").as_deref(),
            Some("192.168.1.0/24")
        );
        assert_eq!(
            normalized_cidr("2001:db8::1/32").as_deref(),
            Some("2001:db8::/32")
        );
        assert_eq!(normalized_cidr("not-a-cidr"), None);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn parses_find_route_output() {
        let route = parse_route_lookup("9\t172.17.178.11", Family::V4).unwrap();
        assert_eq!(route.interface_index, 9);
        assert_eq!(route.next_hop, "172.17.178.11".parse::<IpAddr>().unwrap());

        let on_link = parse_route_lookup("67\t0.0.0.0", Family::V4).unwrap();
        assert_eq!(on_link.next_hop, IpAddr::V4(Ipv4Addr::UNSPECIFIED));

        let empty_next_hop = parse_route_lookup("67\t", Family::V6).unwrap();
        assert_eq!(empty_next_hop.next_hop, IpAddr::V6(Ipv6Addr::UNSPECIFIED));

        assert!(parse_route_lookup("", Family::V4).is_err());
        assert!(parse_route_lookup("x\ty", Family::V4).is_err());
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn dedups_windows_prefixes_preserving_order() {
        let values = vec!["a".to_owned(), "b".to_owned(), "a".to_owned()];
        assert_eq!(
            dedup_preserving_order(values),
            vec!["a".to_owned(), "b".to_owned()]
        );
    }

    /// 只读地验证 PowerShell 查询链路（不需要管理员权限）。
    #[cfg(target_os = "windows")]
    #[test]
    fn windows_helpers_query_local_routes() {
        let loopback = windows_loopback_index().expect("loopback interface should exist");
        let route = windows_find_route("127.0.0.1".parse().unwrap()).unwrap();
        assert_eq!(route.interface_index, loopback);
        assert_eq!(route.next_hop, IpAddr::V4(Ipv4Addr::UNSPECIFIED));

        // loach0 只有在客户端创建过适配器后才存在；不存在时跳过。
        if let Ok(index) = windows_adapter_index("loach0") {
            assert!(index > 0);
        }
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    #[test]
    fn skips_ipv6_routes_without_tun_ipv6_address() {
        assert!(family_ready("0.0.0.0/1", false));
        assert!(!family_ready("2000::/3", false));
        assert!(!family_ready("fc00::/7", false));
        assert!(family_ready("2000::/3", true));
        assert!(family_ready("fc00::/7", true));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn splits_default_routes() {
        assert_eq!(
            expand_default_route("0.0.0.0/0"),
            vec!["0.0.0.0/1".to_owned(), "128.0.0.0/1".to_owned()]
        );
        assert_eq!(
            expand_default_route("::/0"),
            vec!["::/1".to_owned(), "8000::/1".to_owned()]
        );
        assert_eq!(
            expand_default_route("10.0.0.0/8"),
            vec!["10.0.0.0/8".to_owned()]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn checks_cidr_membership() {
        assert!(cidr_contains(
            "10.0.0.0".parse().unwrap(),
            8,
            "10.1.2.3".parse().unwrap()
        ));
        assert!(!cidr_contains(
            "10.0.0.0".parse().unwrap(),
            8,
            "11.1.2.3".parse().unwrap()
        ));
        assert!(cidr_contains(
            "2001:db8::".parse().unwrap(),
            32,
            "2001:db8::1".parse().unwrap()
        ));
        assert!(!cidr_contains(
            "2001:db8::".parse().unwrap(),
            32,
            "2001:db9::1".parse().unwrap()
        ));
        assert!(!cidr_contains(
            "10.0.0.0".parse().unwrap(),
            8,
            "2001:db8::1".parse().unwrap()
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn treats_local_routes_as_host_local() {
        assert!(
            CurrentRoute {
                gateway: None,
                device: None,
                local: true,
            }
            .is_local()
        );
        assert!(
            CurrentRoute {
                gateway: None,
                device: Some("lo".to_owned()),
                local: false,
            }
            .is_local()
        );
        assert!(
            !CurrentRoute {
                gateway: Some("192.168.1.1".parse().unwrap()),
                device: Some("eth0".to_owned()),
                local: false,
            }
            .is_local()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn detects_loopback_address_as_local() {
        let route = current_route("127.0.0.1".parse().unwrap()).unwrap();
        assert!(route.is_local());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn detects_addresses_covered_by_proxy_cidrs() {
        let default_route = vec!["0.0.0.0/0".to_owned()];
        assert!(is_covered_by(
            &default_route,
            "192.168.0.3".parse().unwrap()
        ));
        assert!(!is_covered_by(
            &["10.0.0.0/8".to_owned()],
            "192.168.0.3".parse().unwrap()
        ));
        assert!(is_covered_by(
            &["::/0".to_owned()],
            "2001:db8::1".parse().unwrap()
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn checks_whether_a_cidr_covers_another() {
        assert!(cidr_covers(
            "0.0.0.0".parse().unwrap(),
            0,
            "128.0.0.0".parse().unwrap(),
            1
        ));
        assert!(cidr_covers(
            "10.0.0.0".parse().unwrap(),
            8,
            "10.1.0.0".parse().unwrap(),
            16
        ));
        assert!(!cidr_covers(
            "10.0.0.0".parse().unwrap(),
            8,
            "11.0.0.0".parse().unwrap(),
            8
        ));
        assert!(!cidr_covers(
            "10.0.0.0".parse().unwrap(),
            16,
            "10.0.0.0".parse().unwrap(),
            8
        ));
        assert!(!cidr_covers(
            "10.0.0.0".parse().unwrap(),
            8,
            "2001:db8::".parse().unwrap(),
            32
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn checks_whether_cidrs_overlap() {
        assert!(cidr_overlaps(
            "10.0.0.0".parse().unwrap(),
            8,
            "10.1.0.0".parse().unwrap(),
            16
        ));
        assert!(cidr_overlaps(
            "10.1.0.0".parse().unwrap(),
            16,
            "10.0.0.0".parse().unwrap(),
            8
        ));
        assert!(!cidr_overlaps(
            "10.0.0.0".parse().unwrap(),
            8,
            "11.0.0.0".parse().unwrap(),
            8
        ));
        assert!(!cidr_overlaps(
            "10.0.0.0".parse().unwrap(),
            8,
            "2001:db8::".parse().unwrap(),
            32
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn skips_tun_routes_covered_by_exclude() {
        let all_excluded = vec!["0.0.0.0/0".to_owned()];
        assert!(is_route_excluded("0.0.0.0/1", &all_excluded));
        assert!(is_route_excluded("128.0.0.0/1", &all_excluded));

        let local_only = vec!["10.0.0.0/8".to_owned()];
        assert!(!is_route_excluded("0.0.0.0/1", &local_only));
        assert!(is_route_excluded("10.1.0.0/16", &local_only));

        assert!(!is_route_excluded("0.0.0.0/1", &[]));
    }

    /// 记录执行的命令，并按配置返回 `ip route show exact` 的输出。
    #[cfg(target_os = "linux")]
    struct FakeRunner {
        calls: Rc<RefCell<Vec<String>>>,
        shown: String,
        mutate_success: bool,
        mutate_stderr: String,
    }

    #[cfg(target_os = "linux")]
    impl FakeRunner {
        fn boxed(shown: &str) -> (Box<dyn RouteRunner>, Rc<RefCell<Vec<String>>>) {
            Self::boxed_with(shown, true, "")
        }

        fn boxed_with(
            shown: &str,
            mutate_success: bool,
            mutate_stderr: &str,
        ) -> (Box<dyn RouteRunner>, Rc<RefCell<Vec<String>>>) {
            let calls = Rc::new(RefCell::new(Vec::new()));
            let runner = Self {
                calls: Rc::clone(&calls),
                shown: shown.to_owned(),
                mutate_success,
                mutate_stderr: mutate_stderr.to_owned(),
            };
            (Box::new(runner), calls)
        }
    }

    #[cfg(target_os = "linux")]
    impl RouteRunner for FakeRunner {
        fn run(&mut self, family: Family, args: &[String]) -> Result<CommandOutput> {
            self.calls.borrow_mut().push(describe_command(family, args));
            let is_show = args.get(1).map(String::as_str) == Some("show");
            let success = is_show || self.mutate_success;
            Ok(CommandOutput {
                success,
                stdout: if is_show {
                    self.shown.clone()
                } else {
                    String::new()
                },
                stderr: if success {
                    String::new()
                } else {
                    self.mutate_stderr.clone()
                },
            })
        }
    }

    #[cfg(target_os = "linux")]
    fn test_guard(shown: &str) -> (RouteGuard, Rc<RefCell<Vec<String>>>) {
        let (runner, calls) = FakeRunner::boxed(shown);
        (RouteGuard::with_runner("loach0".to_owned(), runner), calls)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parses_and_matches_shown_routes() {
        let route = ShownRoute::parse("192.168.0.3 via 192.168.1.1 dev wlp2s0 proto static");
        assert_eq!(route.gateway, Some("192.168.1.1".parse().unwrap()));
        assert_eq!(route.device.as_deref(), Some("wlp2s0"));
        assert!(route.matches(Some("192.168.1.1".parse().unwrap()), Some("wlp2s0")));
        assert!(!route.matches(None, Some("wlp2s0")));
        assert!(!route.matches(Some("192.168.1.1".parse().unwrap()), Some("eth0")));

        let connected = ShownRoute::parse(
            "192.168.1.0/24 dev wlp2s0 proto kernel scope link src 192.168.1.2 metric 600",
        );
        assert!(connected.matches(None, Some("wlp2s0")));
        assert!(!connected.matches(None, Some("eth0")));

        let v6 = ShownRoute::parse("2001:db8::1 via fe80::1 dev eth0 metric 1024 pref medium");
        assert!(v6.matches(Some("fe80::1".parse().unwrap()), Some("eth0")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn adds_route_when_prefix_is_free() {
        let (mut guard, calls) = test_guard("");

        guard.add_tun_route("0.0.0.0/1").unwrap();

        assert_eq!(
            calls.borrow().clone(),
            vec![
                "ip route show exact 0.0.0.0/1".to_owned(),
                "ip route add 0.0.0.0/1 dev loach0 proto 66".to_owned(),
            ]
        );
        assert_eq!(guard.entries.len(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reuses_existing_equivalent_route() {
        // 上次异常退出留下的路由：目标一致时直接复用，不再执行 add。
        let (mut guard, calls) = test_guard("0.0.0.0/1 dev loach0 proto 66");

        guard.add_tun_route("0.0.0.0/1").unwrap();

        assert_eq!(
            calls.borrow().clone(),
            vec!["ip route show exact 0.0.0.0/1".to_owned()]
        );
        assert!(guard.entries.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn replaces_conflicting_existing_route() {
        let (mut guard, calls) = test_guard("0.0.0.0/1 dev wlp2s0 proto kernel scope link");

        guard.add_tun_route("0.0.0.0/1").unwrap();

        assert_eq!(
            calls.borrow().clone(),
            vec![
                "ip route show exact 0.0.0.0/1".to_owned(),
                "ip route replace 0.0.0.0/1 dev loach0 proto 66".to_owned(),
            ]
        );
        assert_eq!(guard.entries.len(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reuses_leftover_bypass_route() {
        // 64.0.0.1 这类服务端排除路由在异常退出后会残留在系统里。
        let current = CurrentRoute {
            gateway: Some("192.168.1.1".parse().unwrap()),
            device: Some("wlp2s0".to_owned()),
            local: false,
        };
        let (mut guard, calls) = test_guard("47.250.59.2 via 192.168.1.1 dev wlp2s0 proto boot");

        guard
            .add_host_exception("47.250.59.2".parse().unwrap(), &current)
            .unwrap();

        assert_eq!(
            calls.borrow().clone(),
            vec!["ip route show exact 47.250.59.2/32".to_owned()]
        );
        assert!(guard.entries.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn flushes_stale_routes_by_protocol() {
        let (mut guard, calls) = test_guard("");

        guard.flush_stale_routes();

        assert_eq!(
            calls.borrow().clone(),
            vec![
                "ip route flush proto 66".to_owned(),
                "ip -6 route flush proto 66".to_owned(),
            ]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reports_mutation_failure() {
        let (runner, _calls) =
            FakeRunner::boxed_with("", false, "RTNETLINK answers: Operation not permitted");
        let mut guard = RouteGuard::with_runner("loach0".to_owned(), runner);

        let error = guard.add_tun_route("0.0.0.0/1").unwrap_err();

        assert!(error.to_string().contains("Operation not permitted"));
        assert!(guard.entries.is_empty());
    }

    #[cfg(target_os = "linux")]
    struct FakeHostRunner {
        calls: Arc<Mutex<Vec<String>>>,
        fail: bool,
    }

    #[cfg(target_os = "linux")]
    impl HostRouteRunner for FakeHostRunner {
        fn add(&mut self, prefix: &str, physical: &CurrentRoute) -> Result<()> {
            self.calls.lock().unwrap().push(format!(
                "add {prefix} {:?} {:?}",
                physical.gateway, physical.device
            ));
            if self.fail { bail!("boom") } else { Ok(()) }
        }

        fn remove(&mut self, prefix: &str, family: Family) -> Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("del {prefix} {family:?}"));
            Ok(())
        }
    }

    #[cfg(target_os = "linux")]
    fn physical_route() -> CurrentRoute {
        CurrentRoute {
            gateway: Some("192.168.1.1".parse().unwrap()),
            device: Some("wlp2s0".to_owned()),
            local: false,
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn adds_and_removes_runtime_direct_routes() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let direct = DirectRoutes::with_runner(
            Some(physical_route()),
            vec!["0.0.0.0/0".to_owned()],
            &[],
            Box::new(FakeHostRunner {
                calls: Arc::clone(&calls),
                fail: false,
            }),
        );

        let addr = "47.92.40.27".parse().unwrap();
        assert!(direct.add_host(addr));
        // 重复添加不会产生第二条路由。
        assert!(direct.add_host(addr));
        drop(direct);

        assert_eq!(
            calls.lock().unwrap().clone(),
            vec![
                "add 47.92.40.27/32 Some(192.168.1.1) Some(\"wlp2s0\")".to_owned(),
                "del 47.92.40.27/32 V4".to_owned(),
            ]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn skips_runtime_direct_routes_when_not_needed() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let direct = DirectRoutes::with_runner(
            Some(physical_route()),
            vec!["10.0.0.0/8".to_owned()],
            &["1.2.3.4".parse().unwrap()],
            Box::new(FakeHostRunner {
                calls: Arc::clone(&calls),
                fail: false,
            }),
        );

        // 不在代理网段内，本来就不会进入 TUN。
        assert!(!direct.add_host("192.168.1.5".parse().unwrap()));
        // 启动时已经添加过绕过路由。
        assert!(!direct.add_host("1.2.3.4".parse().unwrap()));
        drop(direct);

        assert!(calls.lock().unwrap().is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reports_runtime_direct_route_failure() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let direct = DirectRoutes::with_runner(
            Some(physical_route()),
            vec!["0.0.0.0/0".to_owned()],
            &[],
            Box::new(FakeHostRunner {
                calls: Arc::clone(&calls),
                fail: true,
            }),
        );

        assert!(!direct.add_host("1.2.3.4".parse().unwrap()));
        drop(direct);

        // 添加失败的路由不会在退出时尝试删除。
        assert_eq!(
            calls.lock().unwrap().clone(),
            vec!["add 1.2.3.4/32 Some(192.168.1.1) Some(\"wlp2s0\")".to_owned()]
        );
    }
}
