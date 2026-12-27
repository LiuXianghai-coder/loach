//! Monitor 插件的流内帧协议。
//!
//! 探测会话运行在独立的 `TargetAddr::Monitor` 隧道 stream 上，握手完成后
//! 每个 `Message::Data` 帧的载荷以 1 字节操作码开头：
//!
//! ```text
//! Ping:     | 0x01 | seq:u32 |
//! Upload:   | 0x02 | total_bytes:u64 |   随后是若干原始数据帧
//! UploadAck:| 0x02 | received:u64 |
//! Download: | 0x03 | total_bytes:u64 |   服务端随后发送若干原始数据帧
//! Info:     | 0x04 |
//! InfoResp: | 0x04 | unix_time:u64 | uptime_secs:u64 |
//! ```

use bytes::{BufMut, Bytes, BytesMut};

/// 单次探测最大数据量（字节）。
pub const MAX_PROBE_BYTES: u64 = 64 * 1024 * 1024;
/// 测速数据帧分块大小。
pub const PROBE_CHUNK_SIZE: usize = 64 * 1024;

pub const OP_PING: u8 = 1;
pub const OP_UPLOAD: u8 = 2;
pub const OP_DOWNLOAD: u8 = 3;
pub const OP_INFO: u8 = 4;

/// 构造 Ping 请求：`[op, seq]`。
pub fn ping_request(seq: u32) -> Bytes {
    let mut buffer = BytesMut::with_capacity(5);
    buffer.put_u8(OP_PING);
    buffer.put_u32(seq);
    buffer.freeze()
}

/// 构造带总字节数的请求/应答：`[op, bytes:u64]`。
pub fn size_payload(op: u8, bytes: u64) -> Bytes {
    let mut buffer = BytesMut::with_capacity(9);
    buffer.put_u8(op);
    buffer.put_u64(bytes);
    buffer.freeze()
}

/// 解析 `[op, bytes:u64]`，要求操作码与长度都匹配。
pub fn parse_size_payload(payload: &[u8], op: u8) -> Option<u64> {
    if payload.len() != 9 || payload[0] != op {
        return None;
    }
    Some(u64::from_be_bytes(payload[1..9].try_into().ok()?))
}

/// 构造 Info 请求：`[op]`。
pub fn info_request() -> Bytes {
    Bytes::from_static(&[OP_INFO])
}

/// 构造 Info 应答：`[op, unix_time:u64, uptime_secs:u64]`。
pub fn info_response(unix_time: u64, uptime_secs: u64) -> Bytes {
    let mut buffer = BytesMut::with_capacity(17);
    buffer.put_u8(OP_INFO);
    buffer.put_u64(unix_time);
    buffer.put_u64(uptime_secs);
    buffer.freeze()
}

/// 解析 Info 应答，返回 `(unix_time, uptime_secs)`。
pub fn parse_info_response(payload: &[u8]) -> Option<(u64, u64)> {
    if payload.len() != 17 || payload[0] != OP_INFO {
        return None;
    }
    let unix_time = u64::from_be_bytes(payload[1..9].try_into().ok()?);
    let uptime_secs = u64::from_be_bytes(payload[9..17].try_into().ok()?);
    Some((unix_time, uptime_secs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_ping_request() {
        let payload = ping_request(7);
        assert_eq!(&payload[..], &[OP_PING, 0, 0, 0, 7]);
    }

    #[test]
    fn roundtrips_size_payload() {
        let payload = size_payload(OP_UPLOAD, 42);
        assert_eq!(parse_size_payload(&payload, OP_UPLOAD), Some(42));
        assert_eq!(parse_size_payload(&payload, OP_DOWNLOAD), None);
        assert_eq!(parse_size_payload(&payload[..8], OP_UPLOAD), None);
    }

    #[test]
    fn roundtrips_info_response() {
        let payload = info_response(1_700_000_000, 123);
        assert_eq!(parse_info_response(&payload), Some((1_700_000_000, 123)));
        assert_eq!(parse_info_response(&payload[..16]), None);
    }
}
