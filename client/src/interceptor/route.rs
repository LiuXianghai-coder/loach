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
use crate::config::parse_cidr;

/// 路由守卫：在 Drop 时删除本次安装的路由。
#[cfg(target_os = "linux")]
pub(super) struct RouteGuard {
    entries: Vec<RouteEntry>,
    device: String,
}

#[cfg(not(target_os = "linux"))]
pub(super) struct RouteGuard;

#[cfg(target_os = "linux")]
struct RouteEntry {
    prefix: String,
    family: Family,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, PartialEq, Eq)]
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

/// 系统 DNS 配置文件；systemd-resolved 的上游服务器单独记录在
/// `/run/systemd/resolve/resolv.conf` 中，需要一并读取。
#[cfg(target_os = "linux")]
const DNS_CONFIG_PATHS: &[&str] = &[
    "/etc/resolv.conf",
    "/run/systemd/resolve/resolv.conf",
    "/run/resolvconf/resolv.conf",
];

#[cfg(target_os = "linux")]
fn install_linux(config: &ClientConfig, device_name: &str, server_addrs: &[IpAddr]) -> RouteGuard {
    let mut guard = RouteGuard {
        entries: Vec::new(),
        device: device_name.to_owned(),
    };

    if config.route.cidrs.is_empty() {
        debug!("route.cidrs 为空，跳过自动路由");
        return guard;
    }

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

    // 3. DNS 服务器绕过 TUN。
    //
    // 当前用户态协议栈只代理 TCP，发往外部 DNS 的 UDP 查询会被直接丢弃，
    // 解析器只能等到超时/重试结束，表现为 ping、浏览器等访问域名时启动很慢。
    // 为 DNS 服务器添加更具体的路由，让解析查询走物理网络。
    for addr in dns_servers_to_bypass(&config.route.cidrs) {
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

/// 解析 `resolv.conf` 中的 `nameserver` 地址。
#[cfg(target_os = "linux")]
fn parse_nameservers(text: &str) -> Vec<IpAddr> {
    let mut servers: Vec<IpAddr> = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() != Some("nameserver") {
            continue;
        }
        let Some(value) = parts.next() else {
            continue;
        };
        // IPv6 链路本地地址可能带有 `%interface` 后缀。
        let value = value.split('%').next().unwrap_or(value);
        if let Ok(addr) = value.parse::<IpAddr>() {
            if !servers.contains(&addr) {
                servers.push(addr);
            }
        }
    }
    servers
}

/// 找出需要绕过 TUN 的 DNS 服务器地址。
#[cfg(target_os = "linux")]
fn dns_servers_to_bypass(cidrs: &[String]) -> Vec<IpAddr> {
    let mut servers: Vec<IpAddr> = Vec::new();
    for path in DNS_CONFIG_PATHS {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        for addr in parse_nameservers(&text) {
            if is_covered_by(cidrs, addr) && !servers.contains(&addr) {
                servers.push(addr);
            }
        }
    }
    servers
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
    fn add_host_exception(&mut self, addr: IpAddr, current: &CurrentRoute) -> Result<()> {
        let prefix = match addr {
            IpAddr::V4(_) => format!("{addr}/32"),
            IpAddr::V6(_) => format!("{addr}/128"),
        };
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
        let mut command = Command::new("ip");
        if family == Family::V6 {
            command.arg("-6");
        }
        command.args(["route", "add", prefix]);
        if let Some(gateway) = current.gateway {
            command.args(["via", &gateway.to_string()]);
        }
        if let Some(device) = &current.device {
            command.args(["dev", device]);
        }
        run_command(&mut command, &format!("ip route add {prefix}"))?;

        self.entries.push(RouteEntry {
            prefix: prefix.to_owned(),
            family,
        });
        Ok(())
    }

    fn add_tun_route(&mut self, cidr: &str) -> Result<()> {
        let family = Family::of_cidr(cidr);
        let mut command = Command::new("ip");
        if family == Family::V6 {
            command.arg("-6");
        }
        command.args(["route", "add", cidr, "dev", &self.device]);
        run_command(
            &mut command,
            &format!("ip route add {cidr} dev {}", self.device),
        )?;

        self.entries.push(RouteEntry {
            prefix: cidr.to_owned(),
            family,
        });
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl Drop for RouteGuard {
    fn drop(&mut self) {
        for entry in self.entries.iter().rev() {
            let mut command = Command::new("ip");
            if entry.family == Family::V6 {
                command.arg("-6");
            }
            command.args(["route", "del", &entry.prefix]);

            match command.output() {
                Ok(output) if output.status.success() => {
                    debug!(route = %entry.prefix, "已删除路由");
                }
                Ok(output) => warn!(
                    route = %entry.prefix,
                    stderr = %String::from_utf8_lossy(&output.stderr).trim(),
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

#[cfg(target_os = "linux")]
fn run_command(command: &mut Command, description: &str) -> Result<()> {
    let output = command
        .output()
        .with_context(|| format!("failed to run: {description}"))?;
    if !output.status.success() {
        bail!(
            "{description} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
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
    fn parses_nameservers_from_resolv_conf() {
        let text = "\
# generated file
nameserver 192.168.0.3
nameserver 127.0.0.53
nameserver fe80::1%3
search example.com
domain example.com
";
        let expected: Vec<IpAddr> = vec![
            "192.168.0.3".parse().unwrap(),
            "127.0.0.53".parse().unwrap(),
            "fe80::1".parse().unwrap(),
        ];
        assert_eq!(parse_nameservers(text), expected);
        assert!(parse_nameservers("nameserver\nnameserver not-an-ip\n").is_empty());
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
}
