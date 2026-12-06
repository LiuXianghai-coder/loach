//! 基于 [`tokio_util::codec::LengthDelimitedCodec`] 的隧道帧编解码器。
//!
//! `LengthDelimitedCodec` 负责 4 字节大端长度前缀的粘包/拆包，
//! 本模块只负责在前缀之内的帧体上解析 [`Message`]。

use std::io;

use bytes::BytesMut;
use thiserror::Error;
use tokio_util::codec::{Decoder, Encoder, LengthDelimitedCodec};

use crate::protocol::{MAX_FRAME_LENGTH, Message, ProtocolError};

/// 隧道帧编解码错误。
#[derive(Debug, Error)]
pub enum CodecError {
    /// 底层长度前缀编解码错误（例如帧超过最大长度）。
    #[error("frame I/O error: {0}")]
    Io(#[from] io::Error),
    /// 帧长度前缀声明的长度超过当前上限。
    ///
    /// 在握手阶段最常见于非 Loach 流量：HTTP 的 `GET `、TLS 的
    /// `\x16\x03\x01` 等开头会被读成几十亿字节的长度。
    #[error("frame size too big: header says {observed} bytes, maximum is {max} bytes")]
    FrameTooLarge { observed: usize, max: usize },
    /// 连接在一个帧写完之前就关闭了；对端可能被重置或进程退出。
    #[error("tunnel closed in the middle of a frame")]
    TruncatedFrame,
    /// 帧体不符合协议定义。
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
}

/// 读写 [`Message`] 的编解码器。
#[derive(Debug)]
pub struct TunnelCodec {
    inner: LengthDelimitedCodec,
    max_frame_length: usize,
}

impl TunnelCodec {
    /// 使用协议定义的最大帧长度创建编解码器。
    pub fn new() -> Self {
        Self::with_max_frame_length(MAX_FRAME_LENGTH)
    }

    /// 使用指定的最大帧长度创建编解码器。
    ///
    /// 服务端在读取握手帧时使用 [`MAX_HANDSHAKE_FRAME_LENGTH`]，
    /// 握手完成后再通过 [`TunnelCodec::set_max_frame_length`] 放宽。
    pub fn with_max_frame_length(max_frame_length: usize) -> Self {
        Self {
            inner: LengthDelimitedCodec::builder()
                .max_frame_length(max_frame_length)
                .new_codec(),
            max_frame_length,
        }
    }

    /// 当前的最大帧长度。
    pub fn max_frame_length(&self) -> usize {
        self.max_frame_length
    }

    /// 运行期调整最大帧长度。
    pub fn set_max_frame_length(&mut self, max_frame_length: usize) {
        self.inner.set_max_frame_length(max_frame_length);
        self.max_frame_length = max_frame_length;
    }

    /// 把 [`LengthDelimitedCodec`] 的 I/O 错误转换为更具体的错误。
    ///
    /// 长度超限时底层返回 `InvalidData`，并且不会消费缓冲区开头的 4 字节
    /// 长度前缀，因此可以把它解析出来放进日志，便于判断对端到底是什么流量。
    fn classify_io_error(&self, error: io::Error, src: &BytesMut) -> CodecError {
        if error.kind() == io::ErrorKind::InvalidData && src.len() >= 4 {
            let observed = u32::from_be_bytes([src[0], src[1], src[2], src[3]]) as usize;
            CodecError::FrameTooLarge {
                observed,
                max: self.max_frame_length,
            }
        } else {
            CodecError::Io(error)
        }
    }
}

impl Default for TunnelCodec {
    fn default() -> Self {
        Self::new()
    }
}

impl Decoder for TunnelCodec {
    type Item = Message;
    type Error = CodecError;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        let frame = match self.inner.decode(src) {
            Ok(frame) => frame,
            Err(error) => return Err(self.classify_io_error(error, src)),
        };
        let Some(frame) = frame else {
            return Ok(None);
        };
        Ok(Some(Message::decode(frame.freeze())?))
    }

    fn decode_eof(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        match self.inner.decode(src) {
            Ok(Some(frame)) => Ok(Some(Message::decode(frame.freeze())?)),
            // 缓冲区为空表示干净关闭；仍有残留字节则说明对端在半帧处断开。
            Ok(None) if src.is_empty() => Ok(None),
            Ok(None) => Err(CodecError::TruncatedFrame),
            Err(error) => Err(self.classify_io_error(error, src)),
        }
    }
}

impl Encoder<Message> for TunnelCodec {
    type Error = CodecError;

    fn encode(&mut self, item: Message, dst: &mut BytesMut) -> Result<(), Self::Error> {
        let mut body = BytesMut::new();
        item.encode(&mut body)?;
        self.inner.encode(body.freeze(), dst)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use bytes::{BufMut, Bytes, BytesMut};

    use super::*;
    use crate::protocol::{Handshake, ProtocolError};

    #[test]
    fn roundtrip_through_codec() {
        let mut codec = TunnelCodec::new();
        let message = Message::Handshake(Handshake::new(
            "example.com:443".parse().unwrap(),
            1_700_000_000,
            [3u8; crate::protocol::NONCE_LENGTH],
            Bytes::from_static(b"token"),
        ));

        let mut buffer = BytesMut::new();
        codec.encode(message.clone(), &mut buffer).unwrap();
        assert_eq!(codec.decode(&mut buffer).unwrap(), Some(message));
        assert!(buffer.is_empty());
    }

    #[test]
    fn partial_frame_waits_for_more_data() {
        let mut codec = TunnelCodec::new();
        let message = Message::Data(Bytes::from_static(b"hello"));
        let mut buffer = BytesMut::new();
        codec.encode(message.clone(), &mut buffer).unwrap();

        let split_at = buffer.len() - 2;
        let mut partial = buffer.split_to(split_at);
        assert_eq!(codec.decode(&mut partial).unwrap(), None);

        partial.extend_from_slice(&buffer);
        assert_eq!(codec.decode(&mut partial).unwrap(), Some(message));
        assert!(partial.is_empty());
    }

    #[test]
    fn oversized_frame_is_rejected() {
        let mut codec = TunnelCodec::new();
        let mut buffer = BytesMut::new();
        buffer.put_u32((MAX_FRAME_LENGTH + 1) as u32);
        match codec.decode(&mut buffer) {
            Err(CodecError::FrameTooLarge { observed, max }) => {
                assert_eq!(observed, MAX_FRAME_LENGTH + 1);
                assert_eq!(max, MAX_FRAME_LENGTH);
            }
            other => panic!("expected FrameTooLarge, got {other:?}"),
        }
    }

    #[test]
    fn smaller_frame_limit_rejects_and_reports_header() {
        let mut codec = TunnelCodec::with_max_frame_length(64);
        assert_eq!(codec.max_frame_length(), 64);

        let mut buffer = BytesMut::new();
        // "GET " 被长度前缀解释为 0x47455420 = 1195725856 字节。
        buffer.extend_from_slice(b"GET / HTTP/1.1\r\n");
        match codec.decode(&mut buffer) {
            Err(CodecError::FrameTooLarge { observed, max }) => {
                assert_eq!(observed, 0x4745_5420);
                assert_eq!(max, 64);
            }
            other => panic!("expected FrameTooLarge, got {other:?}"),
        }
    }

    #[test]
    fn raising_frame_limit_allows_larger_frames() {
        let mut codec = TunnelCodec::with_max_frame_length(64);
        let message = Message::Data(Bytes::from_static(&[0xAA; 128]));

        let mut buffer = BytesMut::new();
        assert!(
            codec.encode(message.clone(), &mut buffer).is_err(),
            "a 129-byte frame must not fit the 64-byte limit"
        );

        codec.set_max_frame_length(MAX_FRAME_LENGTH);
        assert_eq!(codec.max_frame_length(), MAX_FRAME_LENGTH);
        codec.encode(message.clone(), &mut buffer).unwrap();
        assert_eq!(codec.decode(&mut buffer).unwrap(), Some(message));
    }

    #[test]
    fn invalid_payload_is_rejected() {
        let mut codec = TunnelCodec::new();
        let mut buffer = BytesMut::new();
        buffer.put_u32(1);
        buffer.put_u8(0xAA);
        assert!(matches!(
            codec.decode(&mut buffer),
            Err(CodecError::Protocol(ProtocolError::UnknownTag(0xAA)))
        ));
    }

    #[test]
    fn decode_eof_reports_truncated_frame() {
        let mut codec = TunnelCodec::new();
        let message = Message::Data(Bytes::from_static(b"hello"));
        let mut buffer = BytesMut::new();
        codec.encode(message.clone(), &mut buffer).unwrap();

        // 完整帧在 EOF 处仍可正常解码。
        assert_eq!(codec.decode_eof(&mut buffer).unwrap(), Some(message));

        // 只有部分帧时，说明对端在半帧处断开。
        let mut buffer = BytesMut::new();
        codec
            .encode(Message::Data(Bytes::from_static(b"hello")), &mut buffer)
            .unwrap();
        let mut partial = buffer.split_to(buffer.len() - 2);
        assert!(matches!(
            codec.decode_eof(&mut partial),
            Err(CodecError::TruncatedFrame)
        ));

        // 空缓冲区是干净关闭。
        assert!(codec.decode_eof(&mut BytesMut::new()).unwrap().is_none());
    }

    #[test]
    fn encode_rejects_invalid_handshake() {
        let mut codec = TunnelCodec::new();
        let mut buffer = BytesMut::new();
        let handshake = Message::Handshake(Handshake {
            version: 0,
            timestamp: 0,
            nonce: [0u8; crate::protocol::NONCE_LENGTH],
            target: "example.com:80".parse().unwrap(),
            token: Bytes::new(),
        });
        assert!(matches!(
            codec.encode(handshake, &mut buffer),
            Err(CodecError::Protocol(ProtocolError::UnsupportedVersion(0)))
        ));
    }
}
