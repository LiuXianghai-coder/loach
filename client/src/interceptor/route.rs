//! TUN 路由管理。
//!
//! 将配置中的 `route.cidrs` 指向 TUN 设备，并在退出时清理。
//! 由于客户端会按连接向服务端发起 TCP 连接，默认路由场景下必须先把
//! 服务端地址用一条更具体的路由排除在 TUN 之外，否则会形成流量回环。
//!
//! 自动路由目前仅在 Linux 上实现（通过 `ip` 命令）；其他平台只给出提示。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::config::ClientConfig;
#[cfg(not(target_os = "linux"))]
use tracing::warn;
#[cfg(target_os = "linux")]
use tracing::{debug, error, info, warn};

#[cfg(target_os = "linux")]
use std::process::Command;

#[cfg(target_os = "linux")]
use anyhow::{Context, Result, bail};

#[cfg(target_os = "linux")]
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

#[cfg(not(target_os = "linux"))]
pub(super) struct RouteGuard;

#[cfg(target_os = "linux")]
struct RouteEntry {
    prefix: String,
    family: Family,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}

#[cfg(target_os = "linux")]
impl Family {
    fn of_cidr(cidr: &str) -> Self {
        if cidr.contains(':') {
            Family::V6
        } else {
            Family::V4
        }
    }

    #[cfg(target_os = "linux")]
    fn of_ip(ip: IpAddr) -> Self {
        if ip.is_ipv6() { Family::V6 } else { Family::V4 }
    }
}

/// 安装配置中的路由。
///
/// `server_addrs` 是服务端解析得到的地址，用于避免流量回环。
pub(super) fn install(
    config: &ClientConfig,
    device_name: &str,
    server_addrs: &[IpAddr],
) -> RouteGuard {
    #[cfg(target_os = "linux")]
    {
        install_linux(config, device_name, server_addrs)
    }

    #[cfg(not(target_os = "linux"))]
    {
        if !config.route.cidrs.is_empty() {
            warn!(
                device = %device_name,
                routes = ?config.route.cidrs,
                "自动路由目前仅支持 Linux，请手动将上述网段路由到 TUN 设备，\
                 并确保服务端地址不经过 TUN（否则会形成流量回环）"
            );
        }
        let _ = server_addrs;
        RouteGuard
    }
}

#[cfg(target_os = "linux")]
fn install_linux(config: &ClientConfig, device_name: &str, server_addrs: &[IpAddr]) -> RouteGuard {
    let mut guard = RouteGuard::new(device_name.to_owned());

    if config.route.cidrs.is_empty() {
        debug!("route.cidrs 为空，跳过自动路由");
        return guard;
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
                    return guard;
                }
            }
            Err(error) => {
                error!(
                    %addr,
                    %error,
                    "无法查询服务端当前路由，跳过自动路由以避免流量回环"
                );
                return guard;
            }
        }
    }

    // 3. DNS 解析位置：
    //    - client：让 DNS 查询绕过 TUN，由本地解析器直接访问 DNS 服务器；
    //    - server：把 DNS 服务器路由进 TUN，由客户端拦截后交给服务端解析。
    match config.dns.mode {
        DnsMode::Client => {
            install_dns_bypass_routes(&mut guard, &config.route.cidrs, &covered_server_addrs)
        }
        DnsMode::Server => install_dns_capture_routes(&mut guard, server_addrs),
    }

    // 4. 安装 TUN 路由；被 exclude 完全覆盖的网段不添加。
    for cidr in &config.route.cidrs {
        for route in expand_default_route(cidr) {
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
    guard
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
fn install_dns_capture_routes(guard: &mut RouteGuard, server_addrs: &[IpAddr]) {
    for addr in loach_common::dns::system_nameservers() {
        if addr.is_loopback() || addr.is_unspecified() || is_link_local(addr) {
            debug!(%addr, "跳过本机/链路本地的 DNS 服务器");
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

#[cfg(target_os = "linux")]
fn is_link_local(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    }
}

#[cfg(target_os = "linux")]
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
#[cfg(target_os = "linux")]
fn is_covered_by(cidrs: &[String], addr: IpAddr) -> bool {
    cidrs.iter().any(|cidr| match parse_cidr(cidr) {
        Ok((network, prefix)) => cidr_contains(network, prefix, addr),
        Err(_) => false,
    })
}

/// 判断网段 `inner` 是否被 `outer` 完全覆盖。
#[cfg(target_os = "linux")]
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
#[cfg(target_os = "linux")]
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
#[cfg(target_os = "linux")]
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
#[cfg(target_os = "linux")]
fn expand_default_route(cidr: &str) -> Vec<String> {
    match cidr {
        "0.0.0.0/0" => vec!["0.0.0.0/1".to_owned(), "128.0.0.0/1".to_owned()],
        "::/0" => vec!["::/1".to_owned(), "8000::/1".to_owned()],
        _ => vec![cidr.to_owned()],
    }
}

#[cfg(target_os = "linux")]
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
}
