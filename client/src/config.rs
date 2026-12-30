//! 客户端配置解析与校验。

use anyhow::{Context, Result, bail};
use loach_common::{
    mux::{DEFAULT_MUX_CONNECTIONS, DEFAULT_MUX_STREAMS, MAX_MUX_CONNECTIONS, MAX_MUX_STREAMS},
    protocol::TargetAddr,
};
use loach_plugin::config::PluginsConfig;
use serde::Deserialize;
use std::fmt::{Display, Formatter};
use std::{
    fs,
    net::{IpAddr, SocketAddr},
    path::Path,
    str::FromStr,
};

use crate::domain::DomainPatterns;

/// TUN 网卡允许的最小 MTU（IPv6 要求）。
pub const MIN_TUN_MTU: u16 = 1280;

const DEFAULT_TUN_NAME: &str = "loach0";
/// 默认 TUN MTU。
///
/// TUN 只是本地虚拟接口，报文不会直接进入物理链路。较大的 MTU 能让本地
/// 应用与用户态协议栈之间使用更大的 TCP 段，显著减少每包处理和 syscall
/// 次数；netstack-smoltcp 也建议虚拟设备使用 9000。
const DEFAULT_TUN_MTU: u16 = 9000;

/// 客户端完整配置。
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub server: ClientServerConfig,
    pub tun: TunConfig,
    #[serde(default)]
    pub route: RouteConfig,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub mux: MuxConfig,
    #[serde(default)]
    pub tls: TlsConfig,
    #[serde(default)]
    pub capture: CaptureConfig,
    #[serde(default)]
    pub plugins: PluginsConfig,
}

impl Display for ClientConfig {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "server={} tun={} mtu={}",
            self.server.address, self.tun.name, self.tun.mtu
        )
    }
}

/// DNS 解析位置。
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DnsMode {
    /// 由客户端本地解析，DNS 查询走物理网络（默认）。
    #[default]
    Client,
    /// 把 DNS 查询经隧道交给服务端解析。
    Server,
}

/// 直连域名（`route.exclude_domains`）的解析来源。
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DirectResolve {
    /// 由客户端本地解析：使用 `dns.local_upstream` 或系统 DNS，
    /// 通过物理网卡直接查询（默认）。
    #[default]
    Local,
    /// 经隧道交给服务端解析，使用服务端 `[dns] upstream` 得到答案；
    /// 解析完成后仍由客户端从物理网卡直连目标。仅 `mode = "server"` 时生效。
    Server,
}

/// DNS 配置。
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    /// 解析位置：`client`（本地）或 `server`（服务端）。
    #[serde(default)]
    pub mode: DnsMode,
    /// 是否过滤 AAAA 查询，仅 `mode = "server"` 时生效。
    ///
    /// 当前拦截层只安装 IPv4 路由，服务端 DNS 返回的 IPv6 地址无法被代理。
    /// 开启后客户端对 AAAA 查询直接返回空应答（NOERROR/无记录），双栈应用
    /// 会自然回退到 IPv4。
    #[serde(default)]
    pub filter_aaaa: bool,
    /// 是否缓存服务端解析结果，仅 `mode = "server"` 时生效。
    ///
    /// 缓存遵守 DNS 应答中的 TTL：命中时客户端直接合成 A/AAAA 应答，不再
    /// 经过隧道；过期后重新向服务端查询。`route.exclude_domains` 中的直连
    /// 域名始终优先于缓存。
    #[serde(default = "default_dns_cache")]
    pub cache: bool,
    /// 缓存文件路径；缺省使用系统缓存目录。
    #[serde(default)]
    pub cache_file: Option<String>,
    /// 是否临时接管系统 resolver 列表，仅 `mode = "server"` 且 Linux/Windows 时生效。
    ///
    /// - Linux：systemd-resolved 的 127.0.0.53 stub 以及链路本地/IPv6 DNS
    ///   服务器不经过 TUN，可能返回被污染的答案。启用后客户端在运行期间把
    ///   `/etc/resolv.conf` 改写为只包含会被路由进 TUN 的 IPv4 DNS 服务器，
    ///   退出时恢复原内容。
    /// - Windows：DNS Client 按网卡绑定查询接口（不按路由表）并并行查询所有
    ///   网卡的 DNS 服务器，仅靠路由无法拦截系统解析。启用后客户端把 TUN
    ///   子网内的虚拟 DNS 地址（由 `tun.address` 推导，非本机接口地址）配置到
    ///   TUN 网卡并添加根命名空间（`.`）的 NRPT 规则；退出时删除规则并重置
    ///   网卡 DNS。另有独立守护进程在主进程异常终止时执行同样的清理。
    #[serde(default = "default_manage_resolver")]
    pub manage_resolver: bool,
    /// 客户端本地解析使用的 DNS 服务器列表（`ip`、`ip:port`、
    /// `[ipv6]:port`，支持单个字符串或字符串数组）。
    ///
    /// 仅影响客户端自身的本地解析：域名形式的 `server.address` 引导解析、
    /// `capture.filter` 主机名、`dns.mode = "client"` / `direct_resolve = "local"`
    /// 时 `route.exclude_domains` 的直连解析。未配置时使用系统 DNS。
    ///
    /// 该列表只要求客户端可达，不需要也不建议与 `loach-server` 的
    /// `[dns] upstream` 相同；需要使用服务端解析器时请设置
    /// `direct_resolve = "server"`（解析经隧道转发，不要求客户端直连该 DNS）。
    #[serde(
        default,
        deserialize_with = "loach_common::dns::deserialize_upstream_list"
    )]
    pub local_upstream: Option<Vec<String>>,
    /// `route.exclude_domains` 命中域名的 DNS 解析来源，默认 `local`。
    ///
    /// `server` 仅 `mode = "server"` 时生效：DNS 查询经隧道交给服务端，
    /// 由服务端 `[dns] upstream` 解析后返回，客户端仍从物理网卡直连目标。
    #[serde(default)]
    pub direct_resolve: DirectResolve,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            mode: DnsMode::default(),
            filter_aaaa: false,
            cache: default_dns_cache(),
            cache_file: None,
            manage_resolver: default_manage_resolver(),
            local_upstream: None,
            direct_resolve: DirectResolve::default(),
        }
    }
}

impl DnsConfig {
    /// 解析显式配置的本地上游 DNS 地址列表；未配置时返回 `None`。
    pub fn local_upstream_addrs(&self) -> Result<Option<Vec<SocketAddr>>> {
        match &self.local_upstream {
            Some(values) => Ok(Some(loach_common::dns::parse_upstreams(values)?)),
            None => Ok(None),
        }
    }
}

fn default_manage_resolver() -> bool {
    true
}

/// TLS 传输加密配置。
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// 是否启用 TLS 传输加密。服务端与客户端必须同时启用。
    #[serde(default)]
    pub enabled: bool,
    /// 服务端证书（PEM）。启用时必填；客户端固定信任该证书。
    #[serde(default)]
    pub server_cert: Option<String>,
    /// TLS SNI，默认 `loach`。证书固定校验本身不依赖该名字。
    #[serde(default = "default_tls_server_name")]
    pub server_name: String,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            server_cert: None,
            server_name: default_tls_server_name(),
        }
    }
}

/// 抓包调试配置。
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CaptureConfig {
    /// tcpdump 风格过滤表达式，只影响 `debug` 级别的逐包日志。
    ///
    /// 支持协议、地址、端口、域名、进程与应用层协议过滤，例如
    /// `tcp and port 443 and (process curl or domain example.com)`。
    /// 为空时记录所有 TCP/UDP 包。进程过滤目前仅支持 Linux。
    #[serde(default)]
    pub filter: Option<String>,
    /// 是否对每条命中的包都输出 `debug` 日志。
    ///
    /// 默认只在流的进程/域名/应用层协议发生变化时输出 `debug`，其余命中包
    /// 降为 `trace`，避免大文件下载时逐包写日志拖慢 TUN 处理。需要 tcpdump
    /// 式逐包输出时设为 `true`。
    #[serde(default)]
    pub per_packet: bool,
}

/// 多路复用配置。
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MuxConfig {
    /// 与服务端保持的最大 TCP 连接数。
    ///
    /// 所有代理会话都作为逻辑 stream 复用在少量长连接上。连接数过少时，
    /// 单条 TCP 的丢包会阻塞所有 stream；过多则增加 fd 与握手开销。
    #[serde(default = "default_mux_connections")]
    pub connections: usize,
    /// 每条连接允许的最大并发逻辑 stream 数。
    #[serde(default = "default_mux_streams")]
    pub max_streams: usize,
}

impl Default for MuxConfig {
    fn default() -> Self {
        Self {
            connections: DEFAULT_MUX_CONNECTIONS,
            max_streams: DEFAULT_MUX_STREAMS,
        }
    }
}

/// 服务端连接配置。
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClientServerConfig {
    /// 服务端地址，格式为 `host:port`。
    pub address: String,
    /// 与服务端共享的密钥。
    pub token: String,
}

impl Display for ClientServerConfig {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "({})", self.address)
    }
}

/// TUN 虚拟网卡配置。
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TunConfig {
    /// 虚拟网卡名称；Windows 下同时作为 Wintun 适配器名称。
    #[serde(default = "default_tun_name")]
    pub name: String,
    /// 虚拟网卡 MTU。
    ///
    /// TUN 是本地虚拟接口，报文不直接进入物理链路；建议使用 9000，让本地
    /// 应用与用户态协议栈之间使用更大的 TCP 段，减少每包处理与 syscall 次数。
    /// 最小 1280（IPv6 要求）。
    #[serde(default = "default_tun_mtu")]
    pub mtu: u16,
    /// 虚拟网卡地址，CIDR 格式，例如 `10.88.0.1/24`。
    pub address: String,
    /// 虚拟网卡的 IPv6 地址，CIDR 格式，例如 `fd00::1/64`。
    ///
    /// 配置后 TUN 会同时承载 IPv6；`route.cidrs` 中的 IPv6 网段（例如
    /// `2000::/3`、`fc00::/7`）才会被安装。未配置时 IPv6 流量不会进入 TUN。
    #[serde(default)]
    pub ipv6_address: Option<String>,
}

/// 路由规则。
#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    /// 需要走代理的网段，空表示不添加路由。
    #[serde(default)]
    pub cidrs: Vec<String>,
    /// 不经过代理的网段。
    #[serde(default)]
    pub exclude: Vec<String>,
    /// 不经过代理的域名。
    ///
    /// 客户端在 HTTP 请求/TLS ClientHello 中识别实际访问的域名，命中后
    /// 直接从物理网卡连接目标，不经过 `loach-server`。`example.com` 只匹配
    /// 自身，`*.example.com` 匹配其子域名（不匹配 `example.com` 本身）。
    #[serde(default)]
    pub exclude_domains: Vec<String>,
}

impl RouteConfig {
    /// 解析并校验 `exclude_domains` 的通配符模式。
    ///
    /// `example.com` 只匹配自身；`*.example.com` 匹配子域名但不匹配
    /// `example.com` 本身。
    pub(crate) fn normalized_exclude_domains(&self) -> Result<DomainPatterns> {
        DomainPatterns::parse(&self.exclude_domains)
    }
}

impl ClientConfig {
    /// 读取并校验配置文件。
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed to read client config `{}`", path.display()))?;
        Self::parse(&text)
    }

    /// 解析并校验配置文本。
    pub fn parse(text: &str) -> Result<Self> {
        let config: Self = toml::from_str(text).context("failed to parse client config")?;
        config.validate()?;
        Ok(config)
    }

    /// 校验配置字段的合法性。
    pub fn validate(&self) -> Result<()> {
        TargetAddr::from_str(&self.server.address)
            .with_context(|| format!("invalid server.address `{}`", self.server.address))?;
        if self.server.token.trim().is_empty() {
            bail!("server.token must not be empty");
        }
        if self.tun.name.trim().is_empty() {
            bail!("tun.name must not be empty");
        }
        if self.tun.mtu < MIN_TUN_MTU {
            bail!(
                "tun.mtu must be at least {MIN_TUN_MTU}, got {}",
                self.tun.mtu
            );
        }
        parse_cidr(&self.tun.address)
            .with_context(|| format!("invalid tun.address `{}`", self.tun.address))?;
        if let Some(ipv6_address) = &self.tun.ipv6_address {
            let (address, _) = parse_cidr(ipv6_address)
                .with_context(|| format!("invalid tun.ipv6_address `{ipv6_address}`"))?;
            if !address.is_ipv6() {
                bail!("tun.ipv6_address `{ipv6_address}` must be an IPv6 CIDR");
            }
        }
        for cidr in self.route.cidrs.iter().chain(&self.route.exclude) {
            parse_cidr(cidr).with_context(|| format!("invalid route CIDR `{cidr}`"))?;
        }
        self.route
            .normalized_exclude_domains()
            .context("invalid route.exclude_domains")?;
        if let Some(cache_file) = &self.dns.cache_file {
            if cache_file.trim().is_empty() {
                bail!("dns.cache_file must not be empty");
            }
        }
        if let Some(upstream) = &self.dns.local_upstream {
            loach_common::dns::parse_upstreams(upstream).context("invalid dns.local_upstream")?;
        }
        if self.mux.connections == 0 || self.mux.connections > MAX_MUX_CONNECTIONS {
            bail!(
                "mux.connections must be in 1..={MAX_MUX_CONNECTIONS}, got {}",
                self.mux.connections
            );
        }
        if self.mux.max_streams == 0 || self.mux.max_streams > MAX_MUX_STREAMS {
            bail!(
                "mux.max_streams must be in 1..={MAX_MUX_STREAMS}, got {}",
                self.mux.max_streams
            );
        }
        self.plugins.validate().context("invalid plugins")?;
        if self.tls.enabled {
            match self.tls.server_cert.as_deref() {
                Some(path) if !path.trim().is_empty() => {}
                _ => bail!("tls.server_cert must be set when tls.enabled = true"),
            }
            loach_common::tls::parse_server_name(&self.tls.server_name)
                .context("invalid tls.server_name")?;
        }
        Ok(())
    }
}

fn default_mux_connections() -> usize {
    DEFAULT_MUX_CONNECTIONS
}

fn default_tls_server_name() -> String {
    "loach".to_owned()
}

fn default_dns_cache() -> bool {
    true
}

fn default_mux_streams() -> usize {
    DEFAULT_MUX_STREAMS
}

fn default_tun_name() -> String {
    DEFAULT_TUN_NAME.to_owned()
}

fn default_tun_mtu() -> u16 {
    DEFAULT_TUN_MTU
}

pub(crate) fn parse_cidr(value: &str) -> Result<(IpAddr, u8)> {
    let (address, prefix) = value
        .split_once('/')
        .with_context(|| format!("CIDR `{value}` must contain `/`"))?;
    let address: IpAddr = address
        .parse()
        .with_context(|| format!("invalid IP address in CIDR `{value}`"))?;
    let prefix: u8 = prefix
        .parse()
        .with_context(|| format!("invalid prefix length in CIDR `{value}`"))?;
    let max_prefix = if address.is_ipv4() { 32 } else { 128 };
    if prefix > max_prefix {
        bail!("prefix length {prefix} in CIDR `{value}` exceeds {max_prefix}");
    }
    Ok((address, prefix))
}

/// 规范化抓包过滤中的域名：去除空白、尾部点与 `*.` 通配前缀，并转为小写。
///
/// 抓包过滤的 `domain` 条件匹配该域名及其子域名；`route.exclude_domains`
/// 使用 [`DomainPatterns`] 的精确/通配语义，不调用本函数。
pub(crate) fn normalize_domain(value: &str) -> Result<String> {
    let domain = value.trim();
    let domain = domain.strip_prefix("*.").unwrap_or(domain);
    let domain = domain.trim_end_matches('.');
    if domain.is_empty() {
        bail!("domain `{value}` must not be empty");
    }
    if domain.len() > 253 {
        bail!("domain `{value}` is longer than 253 characters");
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("domain `{value}` contains an invalid label");
        }
        if !label
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
        {
            bail!("domain `{value}` contains an invalid character");
        }
    }
    Ok(domain.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
[server]
address = "127.0.0.1:8443"
token = "secret"

[tun]
name = "loach0"
mtu = 1500
address = "10.88.0.1/24"
ipv6_address = "fd00::1/64"

[route]
cidrs = ["0.0.0.0/0"]
exclude = ["127.0.0.0/8"]

[dns]
mode = "client"
filter_aaaa = false
"#;

    #[test]
    fn parses_sample_config() {
        let config = ClientConfig::parse(SAMPLE).unwrap();
        assert_eq!(config.server.address, "127.0.0.1:8443");
        assert_eq!(config.server.token, "secret");
        assert_eq!(config.tun.name, "loach0");
        assert_eq!(config.tun.mtu, 1500);
        assert_eq!(config.tun.address, "10.88.0.1/24");
        assert_eq!(config.tun.ipv6_address.as_deref(), Some("fd00::1/64"));
        assert_eq!(config.route.cidrs, ["0.0.0.0/0"]);
        assert_eq!(config.route.exclude, ["127.0.0.0/8"]);
        assert_eq!(config.dns.mode, DnsMode::Client);
        assert!(!config.dns.filter_aaaa);
        assert!(config.dns.cache);
        assert_eq!(config.dns.cache_file, None);
    }

    #[test]
    fn displays_config_summary() {
        let config = ClientConfig::parse(SAMPLE).unwrap();
        assert_eq!(
            config.to_string(),
            "server=127.0.0.1:8443 tun=loach0 mtu=1500"
        );
    }

    #[test]
    fn parses_dns_cache_options() {
        let text = SAMPLE.replace(
            "filter_aaaa = false",
            "filter_aaaa = false\ncache = false\ncache_file = \"/tmp/loach-dns.toml\"",
        );
        let config = ClientConfig::parse(&text).unwrap();
        assert!(!config.dns.cache);
        assert_eq!(
            config.dns.cache_file.as_deref(),
            Some("/tmp/loach-dns.toml")
        );
    }

    #[test]
    fn rejects_empty_dns_cache_file() {
        let text = SAMPLE.replace(
            "filter_aaaa = false",
            "filter_aaaa = false\ncache_file = \"  \"",
        );
        let error = ClientConfig::parse(&text).unwrap_err();
        assert!(error.to_string().contains("dns.cache_file"));
    }

    #[test]
    fn parses_dns_options() {
        let text = SAMPLE.replace(r#"mode = "client""#, r#"mode = "server""#);
        let text = text.replace("filter_aaaa = false", "filter_aaaa = true");
        let config = ClientConfig::parse(&text).unwrap();
        assert_eq!(config.dns.mode, DnsMode::Server);
        assert!(config.dns.filter_aaaa);
        assert!(config.dns.manage_resolver, "默认应接管系统 resolver");
    }

    #[test]
    fn parses_dns_local_upstream_forms() {
        let text = SAMPLE.replace(
            "filter_aaaa = false",
            "filter_aaaa = false\nlocal_upstream = \"223.5.5.5\"",
        );
        let config = ClientConfig::parse(&text).unwrap();
        assert_eq!(
            config.dns.local_upstream_addrs().unwrap(),
            Some(vec![SocketAddr::from(([223, 5, 5, 5], 53))])
        );

        let text = SAMPLE.replace(
            "filter_aaaa = false",
            "filter_aaaa = false\nlocal_upstream = [\"223.5.5.5:5353\", \"8.8.8.8\"]",
        );
        let config = ClientConfig::parse(&text).unwrap();
        assert_eq!(
            config.dns.local_upstream_addrs().unwrap(),
            Some(vec![
                SocketAddr::from(([223, 5, 5, 5], 5353)),
                SocketAddr::from(([8, 8, 8, 8], 53)),
            ])
        );
    }

    #[test]
    fn rejects_invalid_dns_local_upstream() {
        for value in [
            "local_upstream = []",
            "local_upstream = \"not-an-ip\"",
            "local_upstream = [\"bad\"]",
        ] {
            let text = SAMPLE.replace(
                "filter_aaaa = false",
                &format!("filter_aaaa = false\n{value}"),
            );
            let error = ClientConfig::parse(&text).unwrap_err();
            assert!(
                format!("{error:#}").contains("dns.local_upstream"),
                "`{value}` should mention dns.local_upstream, got: {error:#}"
            );
        }
    }

    #[test]
    fn parses_dns_direct_resolve() {
        let text = SAMPLE.replace(
            "filter_aaaa = false",
            "filter_aaaa = false\ndirect_resolve = \"server\"",
        );
        let config = ClientConfig::parse(&text).unwrap();
        assert_eq!(config.dns.direct_resolve, DirectResolve::Server);

        let text = SAMPLE.replace(
            "filter_aaaa = false",
            "filter_aaaa = false\ndirect_resolve = \"local\"",
        );
        let config = ClientConfig::parse(&text).unwrap();
        assert_eq!(config.dns.direct_resolve, DirectResolve::Local);
    }

    #[test]
    fn rejects_invalid_dns_direct_resolve() {
        let text = SAMPLE.replace(
            "filter_aaaa = false",
            "filter_aaaa = false\ndirect_resolve = \"upstream\"",
        );
        assert!(ClientConfig::parse(&text).is_err());
    }

    #[test]
    fn rejects_legacy_dns_upstream_key() {
        let text = SAMPLE.replace(
            "filter_aaaa = false",
            "filter_aaaa = false\nupstream = \"223.5.5.5\"",
        );
        assert!(
            ClientConfig::parse(&text).is_err(),
            "旧配置应改为 local_upstream / direct_resolve"
        );
    }

    #[test]
    fn parses_manage_resolver() {
        let text = SAMPLE.replace(
            "filter_aaaa = false",
            "filter_aaaa = false\nmanage_resolver = false",
        );
        let config = ClientConfig::parse(&text).unwrap();
        assert!(!config.dns.manage_resolver);
    }

    #[test]
    fn parses_dns_mode() {
        let text = SAMPLE.replace(r#"mode = "client""#, r#"mode = "server""#);
        assert_eq!(
            ClientConfig::parse(&text).unwrap().dns.mode,
            DnsMode::Server
        );

        let text = SAMPLE.replace(r#"mode = "client""#, r#"mode = "upstream""#);
        assert!(ClientConfig::parse(&text).is_err());
    }

    #[test]
    fn parses_exclude_domains() {
        let text = SAMPLE.replace(
            r#"exclude = ["127.0.0.0/8"]"#,
            r#"exclude = ["127.0.0.0/8"]
exclude_domains = ["Example.COM", "*.corp.internal", "example.com."]"#,
        );
        let config = ClientConfig::parse(&text).unwrap();
        assert_eq!(
            config.route.exclude_domains,
            ["Example.COM", "*.corp.internal", "example.com."]
        );
        let domains = config.route.normalized_exclude_domains().unwrap();
        assert!(domains.matches("example.com"));
        assert!(domains.matches("EXAMPLE.COM."));
        assert!(
            !domains.matches("www.example.com"),
            "精确模式不应匹配子域名"
        );
        assert!(domains.matches("api.corp.internal"));
        assert!(
            !domains.matches("corp.internal"),
            "*.corp.internal 不应匹配 apex"
        );
    }

    #[test]
    fn rejects_invalid_exclude_domains() {
        for domain in [
            "",
            " ",
            "*.",
            "bad domain.com",
            "a..b",
            "foo/bar",
            "例子.com",
        ] {
            let text = SAMPLE.replace(
                r#"exclude = ["127.0.0.0/8"]"#,
                &format!(
                    r#"exclude = ["127.0.0.0/8"]
exclude_domains = ["{domain}"]"#
                ),
            );
            assert!(
                ClientConfig::parse(&text).is_err(),
                "`{domain}` should be rejected"
            );
        }

        let long_label = "a".repeat(64);
        let text = SAMPLE.replace(
            r#"exclude = ["127.0.0.0/8"]"#,
            &format!(
                r#"exclude = ["127.0.0.0/8"]
exclude_domains = ["{long_label}.com"]"#
            ),
        );
        assert!(ClientConfig::parse(&text).is_err());
    }

    #[test]
    fn parses_plugins_config() {
        let text = format!(
            "{SAMPLE}\n[plugins.monitor]\nenabled = true\ninterval_secs = 30\nlisten = \"127.0.0.1:9090\"\n"
        );
        let config = ClientConfig::parse(&text).unwrap();
        assert!(config.plugins.monitor.enabled);
        assert_eq!(config.plugins.monitor.interval_secs, 30);
        assert_eq!(
            config.plugins.monitor.listen.as_deref(),
            Some("127.0.0.1:9090")
        );
    }

    #[test]
    fn parses_capture_filter() {
        let text =
            format!("{SAMPLE}\n[capture]\nfilter = \"tcp and port 443\"\nper_packet = true\n");
        let config = ClientConfig::parse(&text).unwrap();
        assert_eq!(config.capture.filter.as_deref(), Some("tcp and port 443"));
        assert!(config.capture.per_packet);

        let config = ClientConfig::parse(&format!("{SAMPLE}\n[capture]\n")).unwrap();
        assert!(!config.capture.per_packet);
    }

    #[test]
    fn rejects_unknown_capture_fields() {
        let text = format!("{SAMPLE}\n[capture]\nunknown = 1\n");
        assert!(ClientConfig::parse(&text).is_err());
    }

    #[test]
    fn applies_defaults_for_optional_fields() {
        let config = ClientConfig::parse(
            r#"
[server]
address = "example.com:8443"
token = "secret"

[tun]
address = "10.88.0.1/24"
"#,
        )
        .unwrap();
        assert_eq!(config.tun.name, DEFAULT_TUN_NAME);
        assert_eq!(config.tun.mtu, DEFAULT_TUN_MTU);
        assert_eq!(config.tun.ipv6_address, None);
        assert_eq!(config.route, RouteConfig::default());
        assert_eq!(config.dns, DnsConfig::default());
        assert_eq!(config.mux, MuxConfig::default());
        assert_eq!(config.capture, CaptureConfig::default());
        assert_eq!(config.plugins, PluginsConfig::default());
    }

    #[test]
    fn rejects_invalid_ipv6_tun_address() {
        for ipv6_address in ["10.0.0.1/24", "not-a-cidr", "fd00::1/129"] {
            let text = SAMPLE.replace(
                r#"ipv6_address = "fd00::1/64""#,
                &format!(r#"ipv6_address = "{ipv6_address}""#),
            );
            assert!(
                ClientConfig::parse(&text).is_err(),
                "`{ipv6_address}` should be rejected"
            );
        }
    }

    #[test]
    fn parses_tls_options() {
        let text = format!(
            "{SAMPLE}\n[tls]\nenabled = true\nserver_cert = \"config/server.crt\"\nserver_name = \"loach.test\"\n"
        );
        let config = ClientConfig::parse(&text).unwrap();
        assert!(config.tls.enabled);
        assert_eq!(config.tls.server_cert.as_deref(), Some("config/server.crt"));
        assert_eq!(config.tls.server_name, "loach.test");
    }

    #[test]
    fn applies_tls_defaults() {
        let config = ClientConfig::parse(SAMPLE).unwrap();
        assert!(!config.tls.enabled);
        assert_eq!(config.tls.server_cert, None);
        assert_eq!(config.tls.server_name, "loach");
    }

    #[test]
    fn rejects_invalid_tls_options() {
        for body in [
            "enabled = true",
            "enabled = true\nserver_cert = \"  \"",
            "enabled = true\nserver_cert = \"config/server.crt\"\nserver_name = \"bad name\"",
        ] {
            let text = format!("{SAMPLE}\n[tls]\n{body}\n");
            assert!(
                ClientConfig::parse(&text).is_err(),
                "`{body}` should be rejected"
            );
        }
    }

    #[test]
    fn parses_mux_options() {
        let text = format!("{SAMPLE}\n[mux]\nconnections = 2\nmax_streams = 128\n");
        let config = ClientConfig::parse(&text).unwrap();
        assert_eq!(config.mux.connections, 2);
        assert_eq!(config.mux.max_streams, 128);
    }

    #[test]
    fn rejects_invalid_mux_options() {
        let invalid = [
            ("connections", "0".to_owned()),
            ("connections", (MAX_MUX_CONNECTIONS + 1).to_string()),
            ("max_streams", "0".to_owned()),
            ("max_streams", (MAX_MUX_STREAMS + 1).to_string()),
        ];
        for (field, value) in invalid {
            let text = format!("{SAMPLE}\n[mux]\n{field} = {value}\n");
            assert!(
                ClientConfig::parse(&text).is_err(),
                "`{field} = {value}` should be rejected"
            );
        }
    }

    #[test]
    fn rejects_empty_token() {
        let text = SAMPLE.replace(r#"token = "secret""#, r#"token = "  ""#);
        let error = ClientConfig::parse(&text).unwrap_err();
        assert!(error.to_string().contains("server.token"));
    }

    #[test]
    fn rejects_invalid_server_address() {
        let text = SAMPLE.replace("127.0.0.1:8443", "not-an-address");
        assert!(ClientConfig::parse(&text).is_err());
    }

    #[test]
    fn rejects_small_mtu() {
        let text = SAMPLE.replace("mtu = 1500", "mtu = 900");
        let error = ClientConfig::parse(&text).unwrap_err();
        assert!(error.to_string().contains("tun.mtu"));
    }

    #[test]
    fn rejects_invalid_cidrs() {
        for cidr in ["10.88.0.1", "10.88.0.1/33", "::1/129", "not-a-cidr/24"] {
            let text = SAMPLE.replace("10.88.0.1/24", cidr);
            assert!(
                ClientConfig::parse(&text).is_err(),
                "`{cidr}` should be rejected"
            );
        }
    }

    #[test]
    fn rejects_invalid_route_cidr() {
        let text = SAMPLE.replace(r#""127.0.0.0/8""#, r#""127.0.0.0/99""#);
        assert!(ClientConfig::parse(&text).is_err());
    }

    #[test]
    fn rejects_unknown_fields() {
        let text = format!("{SAMPLE}\n[unknown]\nvalue = 1\n");
        assert!(ClientConfig::parse(&text).is_err());
    }

    #[test]
    fn loads_config_from_disk() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("client.toml");
        fs::write(&path, SAMPLE).unwrap();

        let config = ClientConfig::load(&path).unwrap();
        assert_eq!(config.server.address, "127.0.0.1:8443");
    }
}
