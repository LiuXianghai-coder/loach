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
}

impl TunnelCodec {
    /// 使用协议定义的最大帧长度创建编解码器。
    pub fn new() -> Self {
        Self {
            inner: LengthDelimitedCodec::builder()
                .max_frame_length(MAX_FRAME_LENGTH)
                .new_codec(),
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
        let Some(frame) = self.inner.decode(src)? else {
            return Ok(None);
        };
        Ok(Some(Message::decode(frame.freeze())?))
    }

    fn decode_eof(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        match self.inner.decode(src)? {
            Some(frame) => Ok(Some(Message::decode(frame.freeze())?)),
            // 缓冲区为空表示干净关闭；仍有残留字节则说明对端在半帧处断开。
            None if src.is_empty() => Ok(None),
            None => Err(CodecError::TruncatedFrame),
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
        assert!(matches!(codec.decode(&mut buffer), Err(CodecError::Io(_))));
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
            target: "example.com:80".parse().unwrap(),
            token: Bytes::new(),
        });
        assert!(matches!(
            codec.encode(handshake, &mut buffer),
            Err(CodecError::Protocol(ProtocolError::UnsupportedVersion(0)))
        ));
    }
}
