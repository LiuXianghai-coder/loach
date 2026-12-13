//! 错误分类工具。

use std::{error::Error as StdError, io::ErrorKind};

use crate::{codec::CodecError, protocol::ProtocolError};

/// 判断错误链中是否包含“对端已断开”这类正常的连接结束。
///
/// 代理转发时，本地应用取消请求、目标主机提前关闭连接、连接被重置
/// 都是正常现象；调用方可以据此把日志降级，而不是报告为异常。
pub fn is_connection_closed<'a, I>(chain: I) -> bool
where
    I: IntoIterator<Item = &'a (dyn StdError + 'static)>,
{
    for error in chain {
        if let Some(io) = error.downcast_ref::<std::io::Error>() {
            if is_io_disconnect(io) {
                return true;
            }
        }
        if let Some(codec) = error.downcast_ref::<CodecError>() {
            match codec {
                CodecError::TruncatedFrame => return true,
                CodecError::Io(io) if is_io_disconnect(io) => return true,
                _ => {}
            }
        }
    }
    false
}

/// 判断错误链是否表示“对端发来的不是 Loach 隧道协议”。
///
/// 服务端端口暴露在公网时，端口扫描、HTTP/TLS 探测，以及客户端地址或
/// 端口配置错误都会连上来；它们的前 4 个字节会被长度前缀解析成巨大的
/// 帧长度（[`CodecError::FrameTooLarge`]）。这类连接在建立会话之前就
/// 结束了，不属于会话异常，调用方可以直接关闭并降低日志级别。
///
/// 协议版本不匹配（[`ProtocolError::UnsupportedVersion`]）返回 `false`：
/// 对端确实是 Loach 客户端，只是版本不同，应当作为异常提示出来。
pub fn is_non_tunnel_traffic<'a, I>(chain: I) -> bool
where
    I: IntoIterator<Item = &'a (dyn StdError + 'static)>,
{
    for error in chain {
        if let Some(codec) = error.downcast_ref::<CodecError>() {
            match codec {
                CodecError::FrameTooLarge { .. } | CodecError::TruncatedFrame => return true,
                CodecError::Io(io) if is_io_disconnect(io) => return true,
                CodecError::Io(_) => {}
                CodecError::Protocol(ProtocolError::UnsupportedVersion(_)) => {}
                CodecError::Protocol(_) => return true,
            }
        }
        if let Some(io) = error.downcast_ref::<std::io::Error>() {
            if is_io_disconnect(io) {
                return true;
            }
        }
    }
    false
}

fn is_io_disconnect(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::BrokenPipe
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::UnexpectedEof
            | ErrorKind::NotConnected
            // yamux 在 stream/connection 已关闭时用 WriteZero 表示“无法写入”。
            | ErrorKind::WriteZero
    )
}

/// 把错误链展开成一行，便于在单行日志里看到具体原因。
///
/// 例如：
/// `failed to establish session for 1.2.3.4:5678: failed to connect to
/// example.com:443: Connection refused (os error 111)`。
///
/// `anyhow::Error` 的 `Display` 只输出最外层的 context，真正的原因藏在
/// `source()` 链中，直接 `%error` 会丢掉关键信息，因此日志里应使用本函数。
pub fn format_chain<'a, I>(chain: I) -> String
where
    I: IntoIterator<Item = &'a (dyn StdError + 'static)>,
{
    let mut messages: Vec<String> = Vec::new();
    for error in chain {
        let message = error.to_string();
        if !message.is_empty() && messages.last() != Some(&message) {
            messages.push(message);
        }
    }
    messages.join(": ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(error: &(dyn StdError + 'static)) -> bool {
        is_connection_closed(std::iter::once(error))
    }

    fn check_non_tunnel(error: &(dyn StdError + 'static)) -> bool {
        is_non_tunnel_traffic(std::iter::once(error))
    }

    #[test]
    fn detects_common_disconnect_errors() {
        assert!(check(&std::io::Error::from(ErrorKind::ConnectionReset)));
        assert!(check(&std::io::Error::from(ErrorKind::BrokenPipe)));
        assert!(check(&std::io::Error::from(ErrorKind::UnexpectedEof)));
        // yamux 的 “connection is closed” 使用 WriteZero。
        assert!(check(&std::io::Error::from(ErrorKind::WriteZero)));
        assert!(!check(&std::io::Error::from(ErrorKind::TimedOut)));
    }

    #[test]
    fn detects_non_tunnel_traffic() {
        assert!(check_non_tunnel(&CodecError::FrameTooLarge {
            observed: 0x4745_5420,
            max: 4096
        }));
        assert!(check_non_tunnel(&CodecError::TruncatedFrame));
        assert!(check_non_tunnel(&CodecError::Protocol(
            ProtocolError::UnknownTag(0xAA)
        )));
        assert!(check_non_tunnel(&CodecError::Io(std::io::Error::from(
            ErrorKind::ConnectionReset
        ))));
        assert!(check_non_tunnel(&std::io::Error::from(
            ErrorKind::UnexpectedEof
        )));

        // 版本不匹配说明对方是 Loach 客户端，只是版本不同，必须作为异常提示。
        assert!(!check_non_tunnel(&CodecError::Protocol(
            ProtocolError::UnsupportedVersion(2)
        )));
        assert!(!check_non_tunnel(&CodecError::Io(std::io::Error::from(
            ErrorKind::TimedOut
        ))));
    }

    #[test]
    fn detects_truncated_tunnel_frames() {
        assert!(check(&CodecError::TruncatedFrame));
        assert!(check(&CodecError::Io(std::io::Error::from(
            ErrorKind::ConnectionReset
        ))));
        assert!(!check(&CodecError::Io(std::io::Error::from(
            ErrorKind::TimedOut
        ))));
    }

    #[derive(Debug, thiserror::Error)]
    #[error("failed to connect")]
    struct Outer(#[source] std::io::Error);

    #[test]
    fn detects_disconnect_in_nested_error_chain() {
        let outer = Outer(std::io::Error::from(ErrorKind::UnexpectedEof));
        let error = anyhow::Error::new(outer);
        assert!(is_connection_closed(error.chain()));
    }

    #[test]
    fn formats_full_error_chain() {
        let outer = Outer(std::io::Error::new(ErrorKind::ConnectionRefused, "refused"));

        let mut chain: Vec<&(dyn StdError + 'static)> = Vec::new();
        let mut current: Option<&(dyn StdError + 'static)> = Some(&outer);
        while let Some(error) = current {
            chain.push(error);
            current = error.source();
        }

        assert_eq!(format_chain(chain), "failed to connect: refused");
        assert_eq!(
            format_chain(std::iter::empty::<&(dyn StdError + 'static)>()),
            ""
        );
    }
}
