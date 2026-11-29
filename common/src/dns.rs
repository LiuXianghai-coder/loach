//! 系统 DNS 配置解析。
//!
//! 客户端用它判断哪些 DNS 服务器需要绕过 TUN；服务端用它选择
//! 替客户端解析 DNS 时使用的上游服务器。

use std::net::IpAddr;

/// 常见的 DNS 配置文件；systemd-resolved 的上游服务器单独记录在其中。
const DNS_CONFIG_PATHS: &[&str] = &[
    "/etc/resolv.conf",
    "/run/systemd/resolve/resolv.conf",
    "/run/resolvconf/resolv.conf",
];

/// 解析 `resolv.conf` 中的 `nameserver` 地址。
pub fn parse_nameservers(text: &str) -> Vec<IpAddr> {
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

/// 读取系统中配置的 DNS 服务器地址（去重、保持顺序）。
pub fn system_nameservers() -> Vec<IpAddr> {
    let mut servers: Vec<IpAddr> = Vec::new();
    for path in DNS_CONFIG_PATHS {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        for addr in parse_nameservers(&text) {
            if !servers.contains(&addr) {
                servers.push(addr);
            }
        }
    }
    servers
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
