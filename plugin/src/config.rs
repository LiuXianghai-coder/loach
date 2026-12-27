//! 插件配置。

use std::net::SocketAddr;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

/// 允许配置的单次测速最大数据量（KiB）。
pub const MAX_PROBE_KB: u64 = 64 * 1024;

/// 客户端/服务端共享的插件配置；当前包含 Monitor 插件。
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PluginsConfig {
    #[serde(default)]
    pub monitor: MonitorConfig,
}

impl PluginsConfig {
    /// 校验所有插件配置。
    pub fn validate(&self) -> Result<()> {
        self.monitor.validate().context("invalid plugins.monitor")
    }
}

/// Monitor 插件配置。
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MonitorConfig {
    /// 是否启用 Monitor 插件；默认关闭。
    #[serde(default)]
    pub enabled: bool,
    /// 周期性探测间隔（秒）。
    #[serde(default = "default_interval_secs")]
    pub interval_secs: u64,
    /// 每轮 Ping 次数，用于计算 RTT/抖动/丢包率。
    #[serde(default = "default_ping_count")]
    pub ping_count: u32,
    /// 上行测速数据量（KiB）；0 表示不测上行。
    #[serde(default = "default_upload_kb")]
    pub upload_kb: u64,
    /// 下行测速数据量（KiB）；0 表示不测下行。
    #[serde(default = "default_download_kb")]
    pub download_kb: u64,
    /// 可选的本地指标 HTTP 监听地址（仅客户端生效），例如 `127.0.0.1:9090`。
    #[serde(default)]
    pub listen: Option<String>,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_secs: default_interval_secs(),
            ping_count: default_ping_count(),
            upload_kb: default_upload_kb(),
            download_kb: default_download_kb(),
            listen: None,
        }
    }
}

impl MonitorConfig {
    /// 校验配置是否在允许范围内。
    pub fn validate(&self) -> Result<()> {
        if self.interval_secs == 0 || self.interval_secs > 86_400 {
            bail!(
                "interval_secs must be in 1..=86400, got {}",
                self.interval_secs
            );
        }
        if self.ping_count == 0 || self.ping_count > 100 {
            bail!("ping_count must be in 1..=100, got {}", self.ping_count);
        }
        if self.upload_kb > MAX_PROBE_KB {
            bail!(
                "upload_kb must be <= {MAX_PROBE_KB}, got {}",
                self.upload_kb
            );
        }
        if self.download_kb > MAX_PROBE_KB {
            bail!(
                "download_kb must be <= {MAX_PROBE_KB}, got {}",
                self.download_kb
            );
        }
        if let Some(listen) = &self.listen {
            if listen.trim().is_empty() {
                bail!("listen must not be empty");
            }
            listen
                .parse::<SocketAddr>()
                .with_context(|| format!("invalid listen `{listen}`"))?;
        }
        Ok(())
    }
}

fn default_interval_secs() -> u64 {
    60
}

fn default_ping_count() -> u32 {
    5
}

fn default_upload_kb() -> u64 {
    256
}

fn default_download_kb() -> u64 {
    512
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_defaults() {
        let config: PluginsConfig = toml::from_str("").unwrap();
        assert!(!config.monitor.enabled);
        assert_eq!(config.monitor.interval_secs, 60);
        assert_eq!(config.monitor.ping_count, 5);
        assert_eq!(config.monitor.upload_kb, 256);
        assert_eq!(config.monitor.download_kb, 512);
        assert_eq!(config.monitor.listen, None);
        config.validate().unwrap();
    }

    #[test]
    fn parses_monitor_config() {
        let config: PluginsConfig = toml::from_str(
            r#"
[monitor]
enabled = true
interval_secs = 30
ping_count = 3
upload_kb = 128
download_kb = 0
listen = "127.0.0.1:9090"
"#,
        )
        .unwrap();
        assert!(config.monitor.enabled);
        assert_eq!(config.monitor.interval_secs, 30);
        assert_eq!(config.monitor.ping_count, 3);
        assert_eq!(config.monitor.upload_kb, 128);
        assert_eq!(config.monitor.download_kb, 0);
        assert_eq!(config.monitor.listen.as_deref(), Some("127.0.0.1:9090"));
        config.validate().unwrap();
    }

    #[test]
    fn rejects_invalid_monitor_config() {
        for (body, expected) in [
            ("interval_secs = 0", "interval_secs"),
            ("ping_count = 0", "ping_count"),
            ("ping_count = 101", "ping_count"),
            ("upload_kb = 70000", "upload_kb"),
            ("download_kb = 70000", "download_kb"),
            ("listen = \"bad\"", "listen"),
            ("listen = \"  \"", "listen"),
        ] {
            let config: PluginsConfig = toml::from_str(&format!("[monitor]\n{body}\n")).unwrap();
            let error = config.validate().unwrap_err();
            assert!(
                format!("{error:#}").contains(expected),
                "`{body}` should mention `{expected}`, got: {error:#}"
            );
        }
    }
}
