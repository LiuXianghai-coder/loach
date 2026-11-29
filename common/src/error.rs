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
}
