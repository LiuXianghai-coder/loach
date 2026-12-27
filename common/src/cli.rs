//! 命令行参数解析。
//!
//! 客户端与服务端共享同一套入口参数：
//!
//! ```text
//! loach-client [--color=<when>] [--no-color] [配置文件]
//! ```
//!
//! `--color` 支持 `auto`（默认，输出到终端时着色）、`always` 和 `never`。
//! 未显式指定时也会参考标准的 `NO_COLOR` 环境变量。

use std::{ffi::OsString, io::IsTerminal, path::PathBuf};

/// 日志颜色输出策略。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ColorChoice {
    /// 仅在输出到终端时使用颜色。
    #[default]
    Auto,
    /// 始终使用颜色。
    Always,
    /// 从不使用颜色。
    Never,
}

impl ColorChoice {
    fn parse(value: &str) -> Result<Self, CliError> {
        match value {
            "auto" => Ok(Self::Auto),
            "always" => Ok(Self::Always),
            "never" => Ok(Self::Never),
            other => Err(CliError::InvalidColor(other.to_owned())),
        }
    }

    /// 当前策略下是否应输出 ANSI 颜色。
    pub fn ansi(self) -> bool {
        match self {
            Self::Always => true,
            Self::Never => false,
            Self::Auto => std::io::stdout().is_terminal(),
        }
    }
}

/// 解析后的命令行选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// 配置文件路径；未指定时由调用方使用默认值。
    pub config_path: Option<PathBuf>,
    /// 日志颜色策略。
    pub color: ColorChoice,
}

impl Options {
    /// 从进程参数（含程序名）解析选项，并读取 `NO_COLOR` 环境变量。
    pub fn parse_from<I, S>(args: I) -> Result<Self, CliError>
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        Self::parse(args, no_color_requested())
    }

    fn parse<I, S>(args: I, no_color: bool) -> Result<Self, CliError>
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        let mut args = args.into_iter().map(Into::into);
        let _program = args.next();
        let mut args = args.peekable();
        let mut config_path = None;
        let mut color = None;

        while let Some(arg) = args.next() {
            if let Some(value) = arg
                .to_str()
                .and_then(|value| value.strip_prefix("--color="))
            {
                color = Some(ColorChoice::parse(value)?);
                continue;
            }

            match arg.to_str() {
                Some("--color") => {
                    let value = args.next().ok_or(CliError::MissingColorValue)?;
                    let Some(value) = value.to_str() else {
                        return Err(CliError::InvalidColor("<non-utf8>".to_owned()));
                    };
                    color = Some(ColorChoice::parse(value)?);
                }
                Some("--no-color") => color = Some(ColorChoice::Never),
                Some("-h" | "--help") => return Err(CliError::Help),
                Some(option) if option.starts_with('-') => {
                    return Err(CliError::UnknownOption(option.to_owned()));
                }
                _ => {
                    if config_path.is_some() {
                        return Err(CliError::UnexpectedArgument(
                            arg.to_string_lossy().into_owned(),
                        ));
                    }
                    config_path = Some(PathBuf::from(arg));
                }
            }
        }

        let color = match color {
            Some(color) => color,
            None if no_color => ColorChoice::Never,
            None => ColorChoice::Auto,
        };

        Ok(Self { config_path, color })
    }
}

fn no_color_requested() -> bool {
    std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty())
}

/// 命令行解析错误。
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CliError {
    #[error("未知选项 `{0}`")]
    UnknownOption(String),
    #[error("选项 `--color` 缺少值（可选 auto、always、never）")]
    MissingColorValue,
    #[error("无效的颜色选项 `{0}`（可选 auto、always、never）")]
    InvalidColor(String),
    #[error("多余的参数 `{0}`（配置文件路径只能指定一次）")]
    UnexpectedArgument(String),
    #[error("显示帮助")]
    Help,
}

/// 在显式设置的 `RUST_LOG` 中补充插件日志过滤指令。
///
/// 常见启动方式是 `RUST_LOG=loach_client=info` / `RUST_LOG=loach_server=info`，
/// 这种按模块过滤的写法会把插件 crate（`loach_plugin`）的日志全部过滤掉。
/// 若用户尚未指定 `loach_plugin`，自动追加 `loach_plugin=info`，保证插件
/// 启动与监测日志可见。
pub fn extend_rust_log_with_plugin(value: &str) -> String {
    let value = value.trim();
    if value.is_empty() {
        return "loach_plugin=info".to_owned();
    }
    if value.contains("loach_plugin") {
        return value.to_owned();
    }
    format!("{value},loach_plugin=info")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str], no_color: bool) -> Result<Options, CliError> {
        Options::parse(args.iter().copied(), no_color)
    }

    #[test]
    fn parses_config_path_and_defaults() {
        let options = parse(&["loach-client", "config/client.toml"], false).unwrap();
        assert_eq!(
            options.config_path,
            Some(PathBuf::from("config/client.toml"))
        );
        assert_eq!(options.color, ColorChoice::Auto);

        let options = parse(&["loach-client"], false).unwrap();
        assert_eq!(options.config_path, None);
        assert_eq!(options.color, ColorChoice::Auto);
    }

    #[test]
    fn parses_color_option_forms() {
        for args in [
            vec!["prog", "--color=never"],
            vec!["prog", "--color", "never"],
            vec!["prog", "--no-color"],
        ] {
            assert_eq!(parse(&args, false).unwrap().color, ColorChoice::Never);
        }

        let options = parse(&["prog", "--color=always", "config.toml"], false).unwrap();
        assert_eq!(options.color, ColorChoice::Always);
        assert_eq!(options.config_path, Some(PathBuf::from("config.toml")));

        // 选项也可以写在配置文件路径之后。
        let options = parse(&["prog", "config.toml", "--color=always"], false).unwrap();
        assert_eq!(options.color, ColorChoice::Always);
        assert_eq!(options.config_path, Some(PathBuf::from("config.toml")));
    }

    #[test]
    fn no_color_env_only_applies_without_explicit_choice() {
        assert_eq!(parse(&["prog"], true).unwrap().color, ColorChoice::Never);
        assert_eq!(
            parse(&["prog", "--color=always"], true).unwrap().color,
            ColorChoice::Always
        );
        assert_eq!(
            parse(&["prog", "--color=auto"], true).unwrap().color,
            ColorChoice::Auto
        );
    }

    #[test]
    fn rejects_invalid_arguments() {
        assert_eq!(
            parse(&["prog", "--color"], false).unwrap_err(),
            CliError::MissingColorValue
        );
        assert!(matches!(
            parse(&["prog", "--color=sometimes"], false),
            Err(CliError::InvalidColor(_))
        ));
        assert!(matches!(
            parse(&["prog", "--bogus"], false),
            Err(CliError::UnknownOption(_))
        ));
        assert!(matches!(
            parse(&["prog", "a.toml", "b.toml"], false),
            Err(CliError::UnexpectedArgument(_))
        ));
        assert_eq!(
            parse(&["prog", "--help"], false).unwrap_err(),
            CliError::Help
        );
    }

    #[test]
    fn ansi_follows_explicit_choice() {
        assert!(ColorChoice::Always.ansi());
        assert!(!ColorChoice::Never.ansi());
    }
    #[test]
    fn extends_rust_log_with_plugin_directive() {
        assert_eq!(
            extend_rust_log_with_plugin("loach_client=info"),
            "loach_client=info,loach_plugin=info"
        );
        assert_eq!(
            extend_rust_log_with_plugin("loach_plugin=debug"),
            "loach_plugin=debug"
        );
        assert_eq!(extend_rust_log_with_plugin("  "), "loach_plugin=info");
    }
}
