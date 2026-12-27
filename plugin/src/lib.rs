//! 可选插件框架。
//!
//! 插件与核心转发逻辑解耦：核心流程只负责创建运行上下文并注册插件，
//! 插件在独立 task 中运行。单个插件启动失败只记录告警，不影响代理转发。
//!
//! 当前内置 [`monitor`] 插件，用于周期测量客户端与服务端之间的 RTT、
//! 抖动、丢包率以及上下行吞吐。

pub mod config;
pub mod monitor;

use std::sync::Arc;

use anyhow::Result;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

/// 可注册到客户端/服务端的插件。
pub trait Plugin: Send + Sync + 'static {
    /// 插件名称（用于日志与注册表展示）。
    fn name(&self) -> &'static str;

    /// 启动插件；应当在后台 task 中运行并立即返回，通过 `shutdown` 退出。
    fn start(&self, shutdown: CancellationToken) -> Result<()>;
}

/// 插件注册表。
#[derive(Default)]
pub struct PluginRegistry {
    plugins: Vec<Arc<dyn Plugin>>,
}

impl PluginRegistry {
    /// 创建空的插件注册表。
    pub fn new() -> Self {
        Self::default()
    }

    /// 注册一个插件。
    pub fn register(&mut self, plugin: Arc<dyn Plugin>) {
        self.plugins.push(plugin);
    }

    /// 启动所有已注册插件；失败的插件只会输出告警。
    pub fn start(&self, shutdown: CancellationToken) {
        for plugin in &self.plugins {
            match plugin.start(shutdown.clone()) {
                Ok(()) => info!(plugin = plugin.name(), "插件已启动"),
                Err(error) => warn!(
                    plugin = plugin.name(),
                    %error,
                    "插件启动失败，已跳过"
                ),
            }
        }
    }

    /// 已注册插件名称。
    pub fn names(&self) -> Vec<&'static str> {
        self.plugins.iter().map(|plugin| plugin.name()).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    use super::*;

    struct DummyPlugin {
        started: Arc<AtomicBool>,
        fail: bool,
    }

    impl Plugin for DummyPlugin {
        fn name(&self) -> &'static str {
            "dummy"
        }

        fn start(&self, _shutdown: CancellationToken) -> Result<()> {
            self.started.store(true, Ordering::SeqCst);
            if self.fail {
                anyhow::bail!("boom");
            }
            Ok(())
        }
    }

    #[test]
    fn starts_registered_plugins_and_isolates_failures() {
        let first = Arc::new(AtomicBool::new(false));
        let second = Arc::new(AtomicBool::new(false));
        let mut registry = PluginRegistry::new();
        registry.register(Arc::new(DummyPlugin {
            started: Arc::clone(&first),
            fail: false,
        }));
        registry.register(Arc::new(DummyPlugin {
            started: Arc::clone(&second),
            fail: true,
        }));
        assert_eq!(registry.names(), vec!["dummy", "dummy"]);
        registry.start(CancellationToken::new());
        assert!(first.load(Ordering::SeqCst));
        assert!(second.load(Ordering::SeqCst));
    }
}
