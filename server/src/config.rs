//! 服务端配置解析与校验。

use std::{
    fs,
    net::{IpAddr, SocketAddr},
    path::Path,
};

use anyhow::{Context, Result, bail};
use loach_common::mux::{DEFAULT_MUX_STREAMS, MAX_MUX_STREAMS};
use loach_plugin::config::PluginsConfig;
use serde::Deserialize;

const DEFAULT_CONNECT_SECS: u64 = 10;
const DEFAULT_IDLE_SECS: u64 = 300;
/// 默认最大并发会话数。
///
/// 多路复用后，会话是隧道连接上的逻辑 stream；每个会话在连接目标时占用
/// 一个文件描述符。桌面环境中的浏览器、QUIC 与后台进程很容易同时维持
/// 数百个连接（keep-alive 连接也会一直占用会话），因此默认留出较大余量。
/// 请确保服务端进程的 `ulimit -n` 足够大（建议至少 4096），否则会先遇到
/// EMFILE；资源有限的服务端可以按需调小。
const DEFAULT_MAX_SESSIONS: usize = 1024;
/// 默认允许的隧道 TCP 连接数。
///
/// 每条连接都复用了很多 stream，数值过大会放大 fd 与内存占用；达到上限
/// 后暂停 `accept`，形成背压。
const DEFAULT_MAX_CONNECTIONS: usize = 64;
/// 默认握手时间戳允许的时钟偏移（秒，双向生效）。
const DEFAULT_HANDSHAKE_WINDOW_SECS: u64 = 60;
/// 默认握手重放缓存最多保留的 nonce 数量。
const DEFAULT_REPLAY_CACHE_MAX_ENTRIES: usize = 1_048_576;
/// 允许配置的最大握手时间窗，避免误配置出过长的可重放区间。
const MAX_HANDSHAKE_WINDOW_SECS: u64 = 3600;

/// 服务端完整配置。
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub server: ServerSection,
    #[serde(default)]
    pub timeout: TimeoutConfig,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub tls: TlsConfig,
    #[serde(default)]
    pub plugins: PluginsConfig,
}

/// TLS 传输加密配置。
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// 是否启用 TLS 传输加密。客户端必须同时启用。
    #[serde(default)]
    pub enabled: bool,
    /// 服务端证书链（PEM）。
    #[serde(default)]
    pub cert: Option<String>,
    /// 服务端私钥（PEM，未加密）。
    #[serde(default)]
    pub key: Option<String>,
}

/// 服务端 DNS 解析配置。
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    /// 上游 DNS 服务器列表，每项格式为 `ip:port` 或 `ip`（默认端口 53）。
    ///
    /// 支持单个字符串或字符串数组。该列表只需要服务端可达，不要求客户端
    /// 能直接访问；客户端可通过 `dns.direct_resolve = "server"` 经隧道
    /// 复用此上游解析直连域名。
    /// 不配置时依次使用系统 `/etc/resolv.conf` 中所有可用的地址作为回退。
    #[serde(
        default,
        deserialize_with = "loach_common::dns::deserialize_upstream_list"
    )]
    pub upstream: Option<Vec<String>>,
}

impl DnsConfig {
    /// 解析实际使用的上游 DNS 地址列表（按优先级排序）。
    ///
    /// 未显式配置时使用系统解析器列表，跳过未指定地址、IPv6 链路本地地址，
    /// 以及服务端没有 IPv6 出口时的 IPv6 地址。查询失败时会依次回退到下一个
    /// 地址，避免单个抖动/不可达的解析器导致所有 DNS 查询失败。
    pub fn upstream_addrs(&self, ipv6_egress: bool) -> Result<Vec<SocketAddr>> {
        match &self.upstream {
            Some(values) => loach_common::dns::parse_upstreams(values),
            None => Ok(usable_upstreams(
                loach_common::dns::system_nameservers(),
                ipv6_egress,
            )),
        }
    }
}

/// 从系统解析器列表中筛选可直接使用的地址。
fn usable_upstreams(
    servers: impl IntoIterator<Item = IpAddr>,
    ipv6_egress: bool,
) -> Vec<SocketAddr> {
    let mut result: Vec<SocketAddr> = Vec::new();
    for ip in servers {
        if ip.is_unspecified() {
            continue;
        }
        if let IpAddr::V6(v6) = ip {
            // 链路本地地址需要 scope id，SocketAddr 无法表达；没有 IPv6
            // 出口时全局 IPv6 地址也不可用。
            if !ipv6_egress || v6.is_unicast_link_local() {
                continue;
            }
        }
        let addr = SocketAddr::new(ip, 53);
        if !result.contains(&addr) {
            result.push(addr);
        }
    }
    result
}

/// 监听配置。
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServerSection {
    /// 监听地址，格式为 `ip:port`。
    pub listen: String,
    /// 与客户端共享的密钥。
    pub token: String,
    /// 允许同时存在的最大上游会话数。
    ///
    /// 多路复用后一个 TCP 连接上可以承载多个会话；该上限作为全局信号量，
    /// 在每个会话连接目标前获取。达到上限时只拒绝新会话，不影响已有会话
    /// 与其他客户端，也不会暂停 `accept`。
    #[serde(default = "default_max_sessions")]
    pub max_sessions: usize,
    /// 允许同时存在的最大隧道 TCP 连接数。
    ///
    /// 达到上限后服务端暂停 `accept`，等已有连接结束后再继续。每条连接
    /// 承载多个 stream，因此不需要像「一条连接一个会话」时那样取很大值。
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// 每条隧道连接允许的最大逻辑 stream 数。
    ///
    /// 由 yamux 在协议层强制执行，超出时新 stream 会被重置。
    #[serde(default = "default_max_streams")]
    pub max_streams: usize,
    /// 握手时间戳允许的时钟偏移（秒，双向生效）。
    ///
    /// 客户端与服务端的系统时钟都需要通过 NTP 等方式保持同步；窗口太小
    /// 会因时钟漂移误拒握手，太大则延长被重放的时间范围。
    #[serde(default = "default_handshake_window_secs")]
    pub handshake_window_secs: u64,
    /// 握手重放缓存最多保留的 nonce 数量。
    ///
    /// 缓存满且没有过期条目时，新握手会被拒绝（fail closed），避免内存
    /// 无界增长。
    #[serde(default = "default_replay_cache_max_entries")]
    pub replay_cache_max_entries: usize,
}

/// 超时配置（秒）。
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TimeoutConfig {
    /// 等待握手以及连接目标主机的超时时间。
    #[serde(default = "default_connect_secs")]
    pub connect_secs: u64,
    /// 会话空闲超时时间。
    ///
    /// 整条会话共享：任一方向有数据都会重置，纯下载/纯上传不会被误判为空闲。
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
        if self.server.max_connections == 0 {
            bail!("server.max_connections must be greater than 0");
        }
        if self.server.max_streams == 0 || self.server.max_streams > MAX_MUX_STREAMS {
            bail!(
                "server.max_streams must be in 1..={MAX_MUX_STREAMS}, got {}",
                self.server.max_streams
            );
        }
        if self.server.handshake_window_secs == 0
            || self.server.handshake_window_secs > MAX_HANDSHAKE_WINDOW_SECS
        {
            bail!(
                "server.handshake_window_secs must be in 1..={MAX_HANDSHAKE_WINDOW_SECS}, got {}",
                self.server.handshake_window_secs
            );
        }
        if self.server.replay_cache_max_entries == 0 {
            bail!("server.replay_cache_max_entries must be greater than 0");
        }
        if self.timeout.connect_secs == 0 {
            bail!("timeout.connect_secs must be greater than 0");
        }
        if self.timeout.idle_secs == 0 {
            bail!("timeout.idle_secs must be greater than 0");
        }
        if let Some(upstream) = &self.dns.upstream {
            loach_common::dns::parse_upstreams(upstream)?;
        }
        self.plugins.validate().context("invalid plugins")?;
        if self.tls.enabled {
            if self
                .tls
                .cert
                .as_deref()
                .is_none_or(|path| path.trim().is_empty())
            {
                bail!("tls.cert must be set when tls.enabled = true");
            }
            if self
                .tls
                .key
                .as_deref()
                .is_none_or(|path| path.trim().is_empty())
            {
                bail!("tls.key must be set when tls.enabled = true");
            }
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

fn default_max_connections() -> usize {
    DEFAULT_MAX_CONNECTIONS
}

fn default_max_streams() -> usize {
    DEFAULT_MUX_STREAMS
}

fn default_handshake_window_secs() -> u64 {
    DEFAULT_HANDSHAKE_WINDOW_SECS
}

fn default_replay_cache_max_entries() -> usize {
    DEFAULT_REPLAY_CACHE_MAX_ENTRIES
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
        assert_eq!(config.server.max_connections, DEFAULT_MAX_CONNECTIONS);
        assert_eq!(config.server.max_streams, DEFAULT_MUX_STREAMS);
        assert_eq!(
            config.server.handshake_window_secs,
            DEFAULT_HANDSHAKE_WINDOW_SECS
        );
        assert_eq!(
            config.server.replay_cache_max_entries,
            DEFAULT_REPLAY_CACHE_MAX_ENTRIES
        );
        assert!(!config.tls.enabled);
        assert_eq!(config.tls.cert, None);
        assert_eq!(config.tls.key, None);
        assert_eq!(config.timeout.connect_secs, 5);
        assert_eq!(config.timeout.idle_secs, 120);
        assert_eq!(
            config.dns.upstream_addrs(true).unwrap(),
            vec![SocketAddr::from(([1, 1, 1, 1], 53))]
        );
    }

    #[test]
    fn filters_unusable_system_upstreams() {
        let servers: Vec<IpAddr> = vec![
            "127.0.0.53".parse().unwrap(),
            "192.168.1.1".parse().unwrap(),
            "fe80::1".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
            "0.0.0.0".parse().unwrap(),
        ];
        assert_eq!(
            usable_upstreams(servers.clone(), false),
            vec![
                SocketAddr::from(([127, 0, 0, 53], 53)),
                SocketAddr::from(([192, 168, 1, 1], 53)),
            ]
        );
        assert_eq!(
            usable_upstreams(servers, true),
            vec![
                SocketAddr::from(([127, 0, 0, 53], 53)),
                SocketAddr::from(([192, 168, 1, 1], 53)),
                SocketAddr::from(([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1], 53)),
            ]
        );
    }

    #[test]
    fn parses_dns_upstream_forms() {
        assert_eq!(
            loach_common::dns::parse_upstream("1.1.1.1").unwrap(),
            SocketAddr::from(([1, 1, 1, 1], 53))
        );
        assert_eq!(
            loach_common::dns::parse_upstream("1.1.1.1:5353").unwrap(),
            SocketAddr::from(([1, 1, 1, 1], 5353))
        );
        assert_eq!(
            loach_common::dns::parse_upstream("[::1]:53").unwrap(),
            SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 53))
        );
        assert!(loach_common::dns::parse_upstream("not-an-ip").is_err());
    }

    #[test]
    fn parses_dns_upstream_list() {
        let text = SAMPLE.replace(
            r#"upstream = "1.1.1.1:53""#,
            r#"upstream = ["1.1.1.1:53", "8.8.8.8"]"#,
        );
        let config = ServerConfig::parse(&text).unwrap();
        assert_eq!(
            config.dns.upstream_addrs(true).unwrap(),
            vec![
                SocketAddr::from(([1, 1, 1, 1], 53)),
                SocketAddr::from(([8, 8, 8, 8], 53)),
            ]
        );
    }

    #[test]
    fn rejects_empty_dns_upstream_list() {
        let text = SAMPLE.replace(r#"upstream = "1.1.1.1:53""#, "upstream = []");
        assert!(ServerConfig::parse(&text).is_err());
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
    fn parses_mux_options() {
        let text = SAMPLE.replace(
            r#"token = "secret""#,
            "token = \"secret\"\nmax_connections = 8\nmax_streams = 128",
        );
        let config = ServerConfig::parse(&text).unwrap();
        assert_eq!(config.server.max_connections, 8);
        assert_eq!(config.server.max_streams, 128);
    }

    #[test]
    fn rejects_invalid_mux_options() {
        for (field, value, expected) in [
            ("max_connections", 0usize, "server.max_connections"),
            ("max_streams", 0usize, "server.max_streams"),
            ("max_streams", MAX_MUX_STREAMS + 1, "server.max_streams"),
        ] {
            let text = SAMPLE.replace(
                r#"token = "secret""#,
                &format!("token = \"secret\"\n{field} = {value}"),
            );
            let error = ServerConfig::parse(&text).unwrap_err();
            assert!(
                error.to_string().contains(expected),
                "`{field} = {value}` should be rejected with `{expected}`"
            );
        }
    }

    #[test]
    fn parses_replay_protection_options() {
        let text = SAMPLE.replace(
            r#"token = "secret""#,
            "token = \"secret\"\nhandshake_window_secs = 30\nreplay_cache_max_entries = 4096",
        );
        let config = ServerConfig::parse(&text).unwrap();
        assert_eq!(config.server.handshake_window_secs, 30);
        assert_eq!(config.server.replay_cache_max_entries, 4096);
    }

    #[test]
    fn rejects_invalid_replay_protection_options() {
        for (field, value, expected) in [
            (
                "handshake_window_secs",
                0u64,
                "server.handshake_window_secs",
            ),
            (
                "handshake_window_secs",
                MAX_HANDSHAKE_WINDOW_SECS + 1,
                "server.handshake_window_secs",
            ),
            (
                "replay_cache_max_entries",
                0u64,
                "server.replay_cache_max_entries",
            ),
        ] {
            let text = SAMPLE.replace(
                r#"token = "secret""#,
                &format!("token = \"secret\"\n{field} = {value}"),
            );
            let error = ServerConfig::parse(&text).unwrap_err();
            assert!(
                error.to_string().contains(expected),
                "`{field} = {value}` should be rejected with `{expected}`"
            );
        }
    }

    #[test]
    fn parses_plugins_config() {
        let text = format!("{SAMPLE}\n[plugins.monitor]\nenabled = true\n");
        let config = ServerConfig::parse(&text).unwrap();
        assert!(config.plugins.monitor.enabled);
    }

    #[test]
    fn parses_tls_options() {
        let text = format!(
            "{SAMPLE}\n[tls]\nenabled = true\ncert = \"config/server.crt\"\nkey = \"config/server.key\"\n"
        );
        let config = ServerConfig::parse(&text).unwrap();
        assert!(config.tls.enabled);
        assert_eq!(config.tls.cert.as_deref(), Some("config/server.crt"));
        assert_eq!(config.tls.key.as_deref(), Some("config/server.key"));
    }

    #[test]
    fn rejects_invalid_tls_options() {
        for body in [
            "enabled = true",
            "enabled = true\ncert = \"config/server.crt\"",
            "enabled = true\nkey = \"config/server.key\"",
            "enabled = true\ncert = \"  \"\nkey = \"config/server.key\"",
            "enabled = true\ncert = \"config/server.crt\"\nkey = \"  \"",
        ] {
            let text = format!("{SAMPLE}\n[tls]\n{body}\n");
            assert!(
                ServerConfig::parse(&text).is_err(),
                "`{body}` should be rejected"
            );
        }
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
        assert_eq!(config.server.max_connections, DEFAULT_MAX_CONNECTIONS);
        assert_eq!(config.server.max_streams, DEFAULT_MUX_STREAMS);
        assert_eq!(
            config.server.handshake_window_secs,
            DEFAULT_HANDSHAKE_WINDOW_SECS
        );
        assert_eq!(
            config.server.replay_cache_max_entries,
            DEFAULT_REPLAY_CACHE_MAX_ENTRIES
        );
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
