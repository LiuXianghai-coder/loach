//! 服务端配置解析与校验。

use std::{
    fs,
    net::{IpAddr, SocketAddr},
    path::Path,
};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

const DEFAULT_CONNECT_SECS: u64 = 10;
const DEFAULT_IDLE_SECS: u64 = 300;
/// 默认最大并发会话数。
///
/// 每个会话会占用「隧道连接 + 目标连接」两个文件描述符，该上限用于
/// 把服务端的 fd 用量控制在常见 `ulimit -n`（1024）之下，避免
/// `accept` 因 `EMFILE` 失败。
const DEFAULT_MAX_SESSIONS: usize = 256;

/// 服务端完整配置。
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub server: ServerSection,
    #[serde(default)]
    pub timeout: TimeoutConfig,
    #[serde(default)]
    pub dns: DnsConfig,
}

/// 服务端 DNS 解析配置。
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    /// 上游 DNS 服务器，格式为 `ip:port` 或 `ip`（默认端口 53）。
    ///
    /// 不配置时读取系统 `/etc/resolv.conf` 中的第一个地址。
    #[serde(default)]
    pub upstream: Option<String>,
}

impl DnsConfig {
    /// 解析实际使用的上游 DNS 地址。
    pub fn upstream_addr(&self) -> Result<Option<SocketAddr>> {
        match &self.upstream {
            Some(value) => Ok(Some(parse_upstream(value)?)),
            None => Ok(loach_common::dns::system_nameservers()
                .into_iter()
                .next()
                .map(|ip| SocketAddr::new(ip, 53))),
        }
    }
}

fn parse_upstream(value: &str) -> Result<SocketAddr> {
    if let Ok(addr) = value.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let ip: IpAddr = value
        .parse()
        .with_context(|| format!("invalid dns.upstream `{value}`"))?;
    Ok(SocketAddr::new(ip, 53))
}

/// 监听配置。
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServerSection {
    /// 监听地址，格式为 `ip:port`。
    pub listen: String,
    /// 与客户端共享的密钥。
    pub token: String,
    /// 允许同时存在的最大会话数。
    ///
    /// 达到上限后服务端会暂停接受新连接，等已有会话结束后再继续，
    /// 从而避免文件描述符耗尽（`Too many open files`）。
    #[serde(default = "default_max_sessions")]
    pub max_sessions: usize,
}

/// 超时配置（秒）。
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TimeoutConfig {
    /// 等待握手以及连接目标主机的超时时间。
    #[serde(default = "default_connect_secs")]
    pub connect_secs: u64,
    /// 会话空闲超时时间。
    #[serde(default = "default_idle_secs")]
    pub idle_secs: u64,
}

impl Default for TimeoutConfig {
    fn default() -> Self {
        Self {
            connect_secs: DEFAULT_CONNECT_SECS,
            idle_secs: DEFAULT_IDLE_SECS,
        }
    }
}

impl ServerConfig {
    /// 读取并校验配置文件。
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed to read server config `{}`", path.display()))?;
        Self::parse(&text)
    }

    /// 解析并校验配置文本。
    pub fn parse(text: &str) -> Result<Self> {
        let config: Self = toml::from_str(text).context("failed to parse server config")?;
        config.validate()?;
        Ok(config)
    }

    /// 校验配置字段的合法性。
    pub fn validate(&self) -> Result<()> {
        self.server
            .listen
            .parse::<SocketAddr>()
            .with_context(|| format!("invalid server.listen `{}`", self.server.listen))?;
        if self.server.token.trim().is_empty() {
            bail!("server.token must not be empty");
        }
        if self.server.max_sessions == 0 {
            bail!("server.max_sessions must be greater than 0");
        }
        if self.timeout.connect_secs == 0 {
            bail!("timeout.connect_secs must be greater than 0");
        }
        if self.timeout.idle_secs == 0 {
            bail!("timeout.idle_secs must be greater than 0");
        }
        if let Some(upstream) = &self.dns.upstream {
            parse_upstream(upstream)?;
        }
        Ok(())
    }
}

fn default_connect_secs() -> u64 {
    DEFAULT_CONNECT_SECS
}

fn default_idle_secs() -> u64 {
    DEFAULT_IDLE_SECS
}

fn default_max_sessions() -> usize {
    DEFAULT_MAX_SESSIONS
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
[server]
listen = "0.0.0.0:8443"
token = "secret"

[timeout]
connect_secs = 5
idle_secs = 120

[dns]
upstream = "1.1.1.1:53"
"#;

    #[test]
    fn parses_sample_config() {
        let config = ServerConfig::parse(SAMPLE).unwrap();
        assert_eq!(config.server.listen, "0.0.0.0:8443");
        assert_eq!(config.server.token, "secret");
        assert_eq!(config.server.max_sessions, DEFAULT_MAX_SESSIONS);
        assert_eq!(config.timeout.connect_secs, 5);
        assert_eq!(config.timeout.idle_secs, 120);
        assert_eq!(
            config.dns.upstream_addr().unwrap(),
            Some(SocketAddr::from(([1, 1, 1, 1], 53)))
        );
    }

    #[test]
    fn parses_dns_upstream_forms() {
        assert_eq!(
            parse_upstream("1.1.1.1").unwrap(),
            SocketAddr::from(([1, 1, 1, 1], 53))
        );
        assert_eq!(
            parse_upstream("1.1.1.1:5353").unwrap(),
            SocketAddr::from(([1, 1, 1, 1], 5353))
        );
        assert_eq!(
            parse_upstream("[::1]:53").unwrap(),
            SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 53))
        );
        assert!(parse_upstream("not-an-ip").is_err());
    }

    #[test]
    fn parses_custom_max_sessions() {
        let text = SAMPLE.replace(
            r#"token = "secret""#,
            "token = \"secret\"\nmax_sessions = 64",
        );
        let config = ServerConfig::parse(&text).unwrap();
        assert_eq!(config.server.max_sessions, 64);
    }

    #[test]
    fn rejects_zero_max_sessions() {
        let text = SAMPLE.replace(
            r#"token = "secret""#,
            "token = \"secret\"\nmax_sessions = 0",
        );
        let error = ServerConfig::parse(&text).unwrap_err();
        assert!(error.to_string().contains("server.max_sessions"));
    }

    #[test]
    fn applies_default_timeouts() {
        let config = ServerConfig::parse(
            r#"
[server]
listen = "127.0.0.1:8443"
token = "secret"
"#,
        )
        .unwrap();
        assert_eq!(config.timeout, TimeoutConfig::default());
        assert_eq!(config.timeout.connect_secs, DEFAULT_CONNECT_SECS);
        assert_eq!(config.timeout.idle_secs, DEFAULT_IDLE_SECS);
    }

    #[test]
    fn rejects_invalid_listen_address() {
        let text = SAMPLE.replace("0.0.0.0:8443", "localhost");
        assert!(ServerConfig::parse(&text).is_err());
    }

    #[test]
    fn rejects_empty_token() {
        let text = SAMPLE.replace(r#"token = "secret""#, r#"token = """#);
        let error = ServerConfig::parse(&text).unwrap_err();
        assert!(error.to_string().contains("server.token"));
    }

    #[test]
    fn rejects_zero_timeouts() {
        assert!(
            ServerConfig::parse(&SAMPLE.replace("connect_secs = 5", "connect_secs = 0")).is_err()
        );
        assert!(ServerConfig::parse(&SAMPLE.replace("idle_secs = 120", "idle_secs = 0")).is_err());
    }

    #[test]
    fn rejects_unknown_fields() {
        let text = format!("{SAMPLE}\n[unknown]\nvalue = 1\n");
        assert!(ServerConfig::parse(&text).is_err());
    }

    #[test]
    fn loads_config_from_disk() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("server.toml");
        fs::write(&path, SAMPLE).unwrap();

        let config = ServerConfig::load(&path).unwrap();
        assert_eq!(config.server.listen, "0.0.0.0:8443");
    }
}
