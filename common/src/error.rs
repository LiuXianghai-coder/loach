//! 错误分类工具。

use std::{error::Error as StdError, io::ErrorKind};

use crate::codec::CodecError;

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

fn is_io_disconnect(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::BrokenPipe
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::UnexpectedEof
            | ErrorKind::NotConnected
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

    #[test]
    fn detects_common_disconnect_errors() {
        assert!(check(&std::io::Error::from(ErrorKind::ConnectionReset)));
        assert!(check(&std::io::Error::from(ErrorKind::BrokenPipe)));
        assert!(check(&std::io::Error::from(ErrorKind::UnexpectedEof)));
        assert!(!check(&std::io::Error::from(ErrorKind::TimedOut)));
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
