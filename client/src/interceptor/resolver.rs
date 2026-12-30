//! `dns.mode = "server"` 时的系统 resolver 接管。
//!
//! TUN 只能拦截经过虚拟网卡的三层流量，以下 DNS 路径不会经过 TUN：
//!
//! - Linux：systemd-resolved 的 `127.0.0.53` stub 在回环内完成解析；
//!   链路本地 / IPv6 DNS 服务器直接走物理网络。
//! - Windows：DNS Client（`ping`、浏览器等 `getaddrinfo`）发送 UDP 查询时
//!   用 `IP_UNICAST_IF` 绑定到配置了该 DNS 服务器的网卡，**不按路由表**
//!   选路；并且 Windows 8.1+ 会同时向所有网卡的 DNS 服务器并行查询，物理
//!   网卡的响应往往先返回。因此仅添加指向 TUN 的路由无法接管系统解析。
//!
//! 这些路径仍按本地网络视角解析，可能返回被污染的答案。因此服务端解析模式
//! 下客户端在运行期间接管系统 resolver，退出时恢复：
//!
//! - Linux：把 `/etc/resolv.conf` 改写为只保留非回环 IPv4 DNS 服务器；
//! - Windows：把 TUN 子网内的虚拟 DNS 地址配置到 TUN 网卡并添加根命名空间
//!   （`.`）的 NRPT 规则（虚拟地址不是本机接口地址，查询会进入 TUN 交给
//!   服务端）。同时启动一个通过管道与父进程解耦的守护进程：父进程无论以何种
//!   方式退出（包括强制结束），管道关闭后都会删除 NRPT 规则并重置网卡 DNS。

#[cfg(target_os = "linux")]
use std::{
    fs,
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
};
#[cfg(target_os = "windows")]
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::windows::process::CommandExt,
    process::{ChildStdin, Command, Stdio},
};

use tracing::{debug, info, warn};

use crate::config::{ClientConfig, DnsMode};

// ===== Linux =====

/// 系统 resolver 配置文件。
#[cfg(target_os = "linux")]
const RESOLV_CONF: &str = "/etc/resolv.conf";
/// 找不到可用的非回环 IPv4 DNS 时使用的兜底地址。
///
/// 查询会被 TUN 拦截并交给服务端，因此只需要是一个合法的 IPv4 地址。
#[cfg(target_os = "linux")]
const FALLBACK_DNS: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);

/// 持有原 `/etc/resolv.conf` 内容，在 Drop 时恢复。
#[cfg(target_os = "linux")]
pub(super) struct SystemResolverGuard {
    path: PathBuf,
    original: String,
    permissions: Option<fs::Permissions>,
    symlink: bool,
}

#[cfg(target_os = "linux")]
impl SystemResolverGuard {
    /// 根据配置接管系统 resolver；不需要或不支持时返回 `None`。
    pub(super) fn install(config: &ClientConfig, _adapter_name: &str) -> Option<Self> {
        if config.dns.mode != DnsMode::Server {
            return None;
        }
        Self::install_at(Path::new(RESOLV_CONF), config.dns.manage_resolver)
    }

    fn install_at(path: &Path, enabled: bool) -> Option<Self> {
        let original = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) => {
                debug!(path = %path.display(), %error, "无法读取系统 resolver 配置");
                return None;
            }
        };
        let Some(rewritten) = rewrite_resolv_conf(&original) else {
            debug!(
                path = %path.display(),
                "系统 resolver 已只包含可被 TUN 拦截的 IPv4 DNS"
            );
            return None;
        };
        if !enabled {
            warn!(
                path = %path.display(),
                "系统 resolver 包含无法被 TUN 拦截的 DNS 服务器（127.0.0.53、IPv6 或\
                 链路本地）；dns.mode = \"server\" 对它们不生效，可能返回污染答案。\
                 可设置 dns.manage_resolver = true 让客户端临时接管"
            );
            return None;
        }

        let symlink = fs::symlink_metadata(path)
            .map(|metadata| metadata.file_type().is_symlink())
            .unwrap_or(false);
        let permissions = fs::metadata(path)
            .ok()
            .map(|metadata| metadata.permissions());
        if let Err(error) = write_resolver(path, &rewritten, permissions.as_ref(), symlink) {
            warn!(
                path = %path.display(),
                %error,
                "写系统 resolver 配置失败，DNS 查询可能绕过隧道"
            );
            return None;
        }
        info!(
            path = %path.display(),
            "已临时接管系统 resolver：移除 127.0.0.53/IPv6/链路本地 DNS，退出时恢复"
        );
        if fs::read_to_string("/etc/nsswitch.conf")
            .map(|text| nss_uses_resolve(&text))
            .unwrap_or(false)
        {
            warn!(
                "/etc/nsswitch.conf 的 hosts 行包含 `resolve`：glibc 会直接查询 \
                 systemd-resolved 的 127.0.0.53 stub，绕过 /etc/resolv.conf；\
                 dns.mode = \"server\" 对这类应用不生效，仍可能拿到污染答案。\
                 请关闭 DNSStubListener 或改用 nss_dns"
            );
        }
        Some(Self {
            path: path.to_path_buf(),
            original,
            permissions,
            symlink,
        })
    }
}

#[cfg(target_os = "linux")]
impl Drop for SystemResolverGuard {
    fn drop(&mut self) {
        match write_resolver(
            &self.path,
            &self.original,
            self.permissions.as_ref(),
            self.symlink,
        ) {
            Ok(()) => debug!(path = %self.path.display(), "已恢复系统 resolver 配置"),
            Err(error) => warn!(
                path = %self.path.display(),
                %error,
                "恢复系统 resolver 配置失败"
            ),
        }
    }
}

/// 写入 resolver 配置。
///
/// 普通文件使用「临时文件 + rename」原子替换，避免其他进程读到半截内容；
/// 符号链接（例如 systemd-resolved 管理的 `stub-resolv.conf`）直接写入目标，
/// 不破坏链接本身。
#[cfg(target_os = "linux")]
fn write_resolver(
    path: &Path,
    contents: &str,
    permissions: Option<&fs::Permissions>,
    symlink: bool,
) -> std::io::Result<()> {
    if symlink {
        return fs::write(path, contents);
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("resolv.conf");
    let temporary = path.with_file_name(format!(".{file_name}.loach.tmp"));
    fs::write(&temporary, contents)?;
    if let Some(permissions) = permissions {
        let _ = fs::set_permissions(&temporary, permissions.clone());
    }
    match fs::rename(&temporary, path) {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = fs::remove_file(&temporary);
            Err(error)
        }
    }
}

/// 判断 `nsswitch.conf` 的 `hosts` 行是否启用了 systemd-resolved 的 `resolve` 模块。
///
/// 启用后 glibc 直接通过 127.0.0.53 stub 解析，不读取 `/etc/resolv.conf`，
/// 客户端无法接管。
#[cfg(target_os = "linux")]
fn nss_uses_resolve(text: &str) -> bool {
    text.lines()
        .find(|line| {
            line.split_whitespace()
                .next()
                .map(|word| word.trim_end_matches(':'))
                == Some("hosts")
        })
        .map(|line| {
            line.split_whitespace()
                .skip(1)
                .any(|module| module == "resolve")
        })
        .unwrap_or(false)
}

/// 生成只包含非回环 IPv4 DNS 服务器的 resolv.conf；无需修改时返回 `None`。
#[cfg(target_os = "linux")]
fn rewrite_resolv_conf(original: &str) -> Option<String> {
    let mut servers: Vec<Ipv4Addr> = Vec::new();
    let mut other: Vec<String> = Vec::new();
    let mut changed = false;
    let mut saw_nameserver = false;

    for line in original.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some("nameserver") {
            saw_nameserver = true;
            let Some(value) = parts.next() else {
                changed = true;
                continue;
            };
            let value = value.split('%').next().unwrap_or(value);
            match value.parse::<IpAddr>() {
                Ok(IpAddr::V4(ip))
                    if !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified() =>
                {
                    if !servers.contains(&ip) {
                        servers.push(ip);
                    }
                }
                // 回环、IPv6、链路本地或非法地址都无法被 TUN 拦截。
                _ => changed = true,
            }
            continue;
        }

        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        other.push(line.to_owned());
    }

    if !saw_nameserver || servers.is_empty() {
        changed = true;
    }
    if !changed {
        return None;
    }
    if servers.is_empty() {
        servers.push(FALLBACK_DNS);
    }

    let mut rewritten = String::from("# loach: 临时移除 TUN 无法拦截的 DNS 服务器\n");
    for server in servers {
        rewritten.push_str("nameserver ");
        rewritten.push_str(&server.to_string());
        rewritten.push('\n');
    }
    for line in other {
        rewritten.push_str(&line);
        rewritten.push('\n');
    }
    Some(rewritten)
}

// ===== Windows =====

/// NRPT 规则上的注释标记，用于识别并清理 loach 添加的规则。
#[cfg(target_os = "windows")]
const NRPT_COMMENT: &str = "loach-dns";
/// NRPT 规则的显示名称。
#[cfg(target_os = "windows")]
const NRPT_DISPLAY_NAME: &str = "loach";

/// 持有本次添加的 NRPT 规则，在 Drop 时删除。
///
/// `watchdog_stdin` 是守护进程的 stdin 管道写端：守护进程阻塞读取该管道，
/// 父进程退出（无论正常退出、崩溃还是被强制结束）时写端由操作系统关闭，
/// 守护进程收到 EOF 后删除 NRPT 规则并重置 TUN 网卡 DNS。
#[cfg(target_os = "windows")]
pub(super) struct SystemResolverGuard {
    rule_name: String,
    adapter_name: String,
    /// 写端在正常 Drop 时清理完规则后再关闭，避免守护进程争抢。
    watchdog_stdin: Option<ChildStdin>,
}

#[cfg(target_os = "windows")]
impl SystemResolverGuard {
    /// 根据配置接管系统 resolver；不需要或失败时返回 `None`。
    pub(super) fn install(config: &ClientConfig, adapter_name: &str) -> Option<Self> {
        if config.dns.mode != DnsMode::Server {
            return None;
        }
        // 先清理上次异常退出可能遗留的规则，即使本次不启用接管也要保证残留失效。
        cleanup_stale_rules(adapter_name);
        let Some(dns) = virtual_dns_address(&config.tun.address) else {
            warn!(
                tun_address = %config.tun.address,
                "无法从 tun.address 推导虚拟 DNS 地址（子网过小）；\
                 dns.mode = \"server\" 对 Windows 系统解析可能不生效"
            );
            return None;
        };
        if !config.dns.manage_resolver {
            warn!(
                "dns.manage_resolver = false：Windows DNS Client 会按网卡直接查询系统 DNS\
                 （不按路由表，且并行查询所有网卡），dns.mode = \"server\" 对系统解析不生效"
            );
            return None;
        }

        // 把虚拟 DNS 配置到 TUN 网卡本身：Windows DNS Client 需要该地址归属于
        // 某个网卡才能确定绑定接口；仅有 NRPT 规则时查询可能无法发出。
        if let Err(error) = set_adapter_dns(adapter_name, dns) {
            warn!(
                adapter = %adapter_name,
                %dns,
                %error,
                "在 TUN 网卡上配置虚拟 DNS 失败，放弃接管系统 DNS（保持本地解析）"
            );
            return None;
        }
        let rule_name = match install_nrpt_rule(dns) {
            Ok(name) => name,
            Err(error) => {
                let _ = reset_adapter_dns(adapter_name);
                warn!(
                    %dns,
                    %error,
                    "添加 Windows NRPT 规则失败，系统 DNS 仍会直接查询物理网卡（请以管理员身份运行）"
                );
                return None;
            }
        };
        let watchdog_stdin = match spawn_watchdog(&rule_name, adapter_name, dns) {
            Ok(stdin) => Some(stdin),
            Err(error) => {
                warn!(
                    %error,
                    "启动 Windows DNS 清理守护进程失败，强制退出时可能遗留 NRPT 规则"
                );
                None
            }
        };
        info!(
            %dns,
            adapter = %adapter_name,
            "已接管 Windows 系统 DNS：TUN 网卡虚拟 DNS + 根 NRPT 规则，退出或异常终止时自动清理"
        );
        Some(Self {
            rule_name,
            adapter_name: adapter_name.to_owned(),
            watchdog_stdin,
        })
    }
}

#[cfg(target_os = "windows")]
impl Drop for SystemResolverGuard {
    fn drop(&mut self) {
        // 先同步清理，再关闭守护进程管道，避免正常退出时依赖守护进程。
        let result = powershell(
            "Remove-DnsClientNrptRule -Name $env:LOACH_RULE -Force -ErrorAction Stop",
            &[("LOACH_RULE", self.rule_name.clone())],
        );
        match result {
            Ok(_) => debug!(rule = %self.rule_name, "已删除 Windows NRPT 规则"),
            Err(error) => warn!(
                rule = %self.rule_name,
                %error,
                "删除 Windows NRPT 规则失败，将由守护进程或下次启动清理"
            ),
        }
        if let Err(error) = reset_adapter_dns(&self.adapter_name) {
            debug!(adapter = %self.adapter_name, %error, "重置 TUN 网卡 DNS 失败");
        }
        // 关闭管道，守护进程收到 EOF 后会再次确认清理。
        self.watchdog_stdin.take();
    }
}

/// 推导 TUN 子网内用作虚拟 DNS 的地址。
///
/// 必须避开本机接口地址 `tun.address`：Windows DNS Client 查询发往接口自身
/// 地址时会被内核本地回环，不会进入 Wintun。通常取子网第 2 个主机地址
/// （例如 `10.88.0.1/24` → `10.88.0.2`）。
#[cfg(target_os = "windows")]
pub(super) fn virtual_dns_address(cidr: &str) -> Option<IpAddr> {
    let (address, prefix) = crate::config::parse_cidr(cidr).ok()?;
    match address {
        IpAddr::V4(_) if prefix > 30 => None,
        IpAddr::V4(ip) => {
            let network = u32::from(ip) & u32::from(super::route::ipv4_netmask(prefix));
            let limit = 1u32 << (32 - prefix);
            for offset in [2u32, 3, 1] {
                // 排除网络地址、广播地址与超出子网的偏移。
                if offset >= limit - 1 {
                    continue;
                }
                let candidate = IpAddr::V4(Ipv4Addr::from(network + offset));
                if candidate != address {
                    return Some(candidate);
                }
            }
            None
        }
        IpAddr::V6(_) if prefix > 126 => None,
        IpAddr::V6(ip) => {
            let mask = u128::from(super::route::ipv6_netmask(prefix));
            let network = u128::from(ip) & mask;
            let limit = 1u128 << (128 - prefix);
            for offset in [2u128, 3, 1] {
                if offset >= limit {
                    continue;
                }
                let candidate = IpAddr::V6(Ipv6Addr::from(network + offset));
                if candidate != address {
                    return Some(candidate);
                }
            }
            None
        }
    }
}

/// 启动时清理上次异常退出遗留的 NRPT 规则。
///
/// 即使本次以 `dns.mode = "client"` 启动或后续初始化失败，也应先让残留规则
/// 失效，避免系统 DNS 继续指向不存在的虚拟 DNS 地址而全部超时。
#[cfg(target_os = "windows")]
pub(super) fn cleanup_stale_rules(adapter_name: &str) {
    if let Err(error) = remove_stale_rules(adapter_name) {
        debug!(%error, "清理遗留 Windows NRPT 规则失败");
    }
}

/// 删除所有带 loach 标记的 NRPT 规则（上次异常退出遗留），并重置 TUN 网卡
/// 上可能残留的虚拟 DNS 配置（适配器不存在时忽略）。
#[cfg(target_os = "windows")]
fn remove_stale_rules(adapter_name: &str) -> Result<(), String> {
    powershell(
        r#"
Get-DnsClientNrptRule -ErrorAction SilentlyContinue |
    Where-Object { $_.Comment -eq $env:LOACH_COMMENT } |
    ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force -ErrorAction SilentlyContinue }
$servers = @((Get-DnsClientServerAddress -InterfaceAlias $env:LOACH_ADAPTER -ErrorAction SilentlyContinue).ServerAddresses)
if ($servers.Count -gt 0) {
    Set-DnsClientServerAddress -InterfaceAlias $env:LOACH_ADAPTER -ResetServerAddresses -ErrorAction SilentlyContinue
}
"#,
        &[
            ("LOACH_COMMENT", NRPT_COMMENT.to_owned()),
            ("LOACH_ADAPTER", adapter_name.to_owned()),
        ],
    )
    .map(|_| ())
}

/// 把虚拟 DNS 地址配置到 TUN 网卡。
#[cfg(target_os = "windows")]
fn set_adapter_dns(adapter_name: &str, dns: IpAddr) -> Result<(), String> {
    powershell(
        "Set-DnsClientServerAddress -InterfaceAlias $env:LOACH_ADAPTER -ServerAddresses $env:LOACH_DNS -ErrorAction Stop",
        &[
            ("LOACH_ADAPTER", adapter_name.to_owned()),
            ("LOACH_DNS", dns.to_string()),
        ],
    )
    .map(|_| ())
}

/// 重置 TUN 网卡 DNS（恢复为默认/DHCP，清除静态虚拟 DNS）。
#[cfg(target_os = "windows")]
fn reset_adapter_dns(adapter_name: &str) -> Result<(), String> {
    powershell(
        "Set-DnsClientServerAddress -InterfaceAlias $env:LOACH_ADAPTER -ResetServerAddresses -ErrorAction SilentlyContinue",
        &[("LOACH_ADAPTER", adapter_name.to_owned())],
    )
    .map(|_| ())
}

/// 添加根命名空间 NRPT 规则，返回规则名。
#[cfg(target_os = "windows")]
fn install_nrpt_rule(dns: IpAddr) -> Result<String, String> {
    let output = powershell(
        r#"
$rule = Add-DnsClientNrptRule -Namespace '.' -NameServers $env:LOACH_DNS -Comment $env:LOACH_COMMENT -DisplayName $env:LOACH_NAME -PassThru -ErrorAction Stop
Write-Output ("NAME=" + $rule.Name)
"#,
        &[
            ("LOACH_DNS", dns.to_string()),
            ("LOACH_COMMENT", NRPT_COMMENT.to_owned()),
            ("LOACH_NAME", NRPT_DISPLAY_NAME.to_owned()),
        ],
    )?;
    output
        .lines()
        .map(str::trim)
        .filter_map(|line| line.strip_prefix("NAME="))
        .map(str::trim)
        .find(|name| !name.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| "Add-DnsClientNrptRule returned no rule name".to_owned())
}

/// `CREATE_NO_WINDOW`：不创建控制台窗口，也不受父进程控制台 Ctrl+C 影响。
#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// `CREATE_NEW_PROCESS_GROUP`：与父进程分属不同进程组，避免被同组信号终止。
#[cfg(target_os = "windows")]
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

/// 启动独立守护进程：阻塞读取 stdin 管道，父进程无论以何种方式退出（包括被
/// 强制结束）时管道写端关闭，守护进程收到 EOF 后清理 NRPT 规则与网卡 DNS。
///
/// 返回 stdin 管道写端，调用方必须持有到进程结束。
#[cfg(target_os = "windows")]
fn spawn_watchdog(
    rule_name: &str,
    adapter_name: &str,
    dns: IpAddr,
) -> Result<ChildStdin, String> {
    let script = r#"
$ErrorActionPreference = 'SilentlyContinue'
while ($null -ne [Console]::In.ReadLine()) {}
Remove-DnsClientNrptRule -Name $env:LOACH_RULE -Force -ErrorAction SilentlyContinue
$servers = @((Get-DnsClientServerAddress -InterfaceAlias $env:LOACH_ADAPTER -ErrorAction SilentlyContinue).ServerAddresses)
if ($servers -contains $env:LOACH_DNS) {
    Set-DnsClientServerAddress -InterfaceAlias $env:LOACH_ADAPTER -ResetServerAddresses -ErrorAction SilentlyContinue
}
"#;
    let mut command = Command::new("powershell.exe");
    command
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            script,
        ])
        .env("LOACH_RULE", rule_name)
        .env("LOACH_ADAPTER", adapter_name)
        .env("LOACH_DNS", dns.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    let mut child = command
        .spawn()
        .map_err(|error| format!("failed to spawn watchdog: {error}"))?;
    child
        .stdin
        .take()
        .ok_or_else(|| "watchdog stdin pipe unavailable".to_owned())
}

#[cfg(target_os = "windows")]
fn powershell(script: &str, vars: &[(&str, String)]) -> Result<String, String> {
    let preamble = "$OutputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); \
         $ErrorActionPreference = 'Stop'; ";
    let script = format!("{preamble}{script}");
    let mut command = Command::new("powershell.exe");
    command.args(["-NoProfile", "-NonInteractive", "-Command", &script]);
    for (name, value) in vars {
        command.env(name, value);
    }
    let output = command
        .output()
        .map_err(|error| format!("failed to run powershell.exe: {error}"))?;
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    Err(if stderr.is_empty() {
        "powershell.exe failed without output".to_owned()
    } else {
        stderr
    })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn removes_loopback_and_non_ipv4_servers() {
        let original = "# comment\n\
                        nameserver 192.168.0.3\n\
                        nameserver 127.0.0.53\n\
                        nameserver fe80::1%3\n\
                        search lan\n\
                        options edns0\n";
        let rewritten = rewrite_resolv_conf(original).expect("should rewrite");
        assert!(rewritten.contains("nameserver 192.168.0.3"));
        assert!(!rewritten.contains("127.0.0.53"));
        assert!(!rewritten.contains("fe80::1"));
        assert!(rewritten.contains("search lan"));
        assert!(rewritten.contains("options edns0"));
    }

    #[test]
    fn leaves_capturable_ipv4_config_untouched() {
        assert!(rewrite_resolv_conf("nameserver 192.168.0.3\nsearch lan\n").is_none());
    }

    #[test]
    fn falls_back_when_no_ipv4_server_remains() {
        let rewritten =
            rewrite_resolv_conf("nameserver 127.0.0.53\nnameserver fe80::1%3\n").unwrap();
        assert!(rewritten.contains("nameserver 8.8.8.8"));
    }

    #[test]
    fn detects_nss_resolve_module() {
        assert!(nss_uses_resolve(
            "passwd: files\nhosts: files mdns4_minimal [NOTFOUND=return] resolve [!UNAVAIL=return] dns\n"
        ));
        assert!(!nss_uses_resolve(
            "passwd: files\nhosts: files mdns4_minimal [NOTFOUND=return] dns mymachines\n"
        ));
        assert!(!nss_uses_resolve("passwd: files\n"));
    }

    #[test]
    fn restores_original_file_on_drop() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("resolv.conf");
        let original = "nameserver 127.0.0.53\nnameserver 192.168.0.3\nsearch lan\n";
        fs::write(&path, original).unwrap();
        {
            let guard = SystemResolverGuard::install_at(&path, true).unwrap();
            let current = fs::read_to_string(&path).unwrap();
            assert!(!current.contains("127.0.0.53"));
            assert!(current.contains("192.168.0.3"));
            drop(guard);
        }
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
    }

    #[test]
    fn disabled_management_leaves_file_untouched() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("resolv.conf");
        let original = "nameserver 127.0.0.53\n";
        fs::write(&path, original).unwrap();
        assert!(SystemResolverGuard::install_at(&path, false).is_none());
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
    }
}

#[cfg(all(test, target_os = "windows"))]
mod tests {
    use super::*;

    #[test]
    fn derives_virtual_dns_inside_tun_subnet() {
        assert_eq!(
            virtual_dns_address("10.88.0.1/24"),
            Some("10.88.0.2".parse().unwrap())
        );
        // 配置地址恰好是子网第 2 个主机地址时顺延到下一个可用地址。
        assert_eq!(
            virtual_dns_address("10.88.0.2/24"),
            Some("10.88.0.3".parse().unwrap())
        );
        assert_eq!(
            virtual_dns_address("10.88.0.1/30"),
            Some("10.88.0.2".parse().unwrap())
        );
        assert_eq!(
            virtual_dns_address("fd00::1/64"),
            Some("fd00::2".parse().unwrap())
        );
        // 子网过小，无法避开本机地址。
        assert_eq!(virtual_dns_address("10.88.0.1/32"), None);
        assert_eq!(virtual_dns_address("fd00::1/128"), None);
    }
}
