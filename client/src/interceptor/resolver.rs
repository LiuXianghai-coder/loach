//! `dns.mode = "server"` 时的系统 resolver 接管。
//!
//! TUN 只能拦截经过虚拟网卡的三层流量，以下 DNS 路径不会经过 TUN：
//!
//! - systemd-resolved 的 `127.0.0.53` stub 在回环内完成解析；
//! - 链路本地 / IPv6 DNS 服务器直接走物理网络。
//!
//! 这些路径仍按本地网络视角解析，可能返回被污染的答案；浏览器等应用还会
//! 同时向多个 nameserver 发查询并采用最先返回的结果，本地 stub 几乎总是
//! 先返回。因此服务端解析模式下，客户端在运行期间把 `/etc/resolv.conf`
//! 改写为只保留非回环 IPv4 DNS 服务器（这些查询会被路由进 TUN 交给服务端
//! 解析），进程退出时恢复原内容。

use std::{
    fs,
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
};

use tracing::{debug, info, warn};

use crate::config::{ClientConfig, DnsMode};

/// 系统 resolver 配置文件。
const RESOLV_CONF: &str = "/etc/resolv.conf";
/// 找不到可用的非回环 IPv4 DNS 时使用的兜底地址。
///
/// 查询会被 TUN 拦截并交给服务端，因此只需要是一个合法的 IPv4 地址。
const FALLBACK_DNS: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);

/// 持有原 `/etc/resolv.conf` 内容，在 Drop 时恢复。
pub(super) struct SystemResolverGuard {
    path: PathBuf,
    original: String,
    permissions: Option<fs::Permissions>,
    symlink: bool,
}

impl SystemResolverGuard {
    /// 根据配置接管系统 resolver；不需要或不支持时返回 `None`。
    pub(super) fn install(config: &ClientConfig) -> Option<Self> {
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

#[cfg(test)]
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
