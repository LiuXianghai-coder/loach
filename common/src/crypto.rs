//! 隧道握手鉴权。
//!
//! 客户端与服务端共享一个密钥：客户端使用 HMAC-SHA256 对
//! `version || timestamp || nonce || target` 的规范编码签名，将签名作为
//! 握手帧中的 token 发送；服务端重新计算并做常数时间比较，从而阻止未授权
//! 客户端把服务端当作开放代理使用。
//!
//! 时间戳与 nonce 由服务端会话层校验：时间戳必须落在允许的时钟偏移窗口
//! 内，nonce 在窗口内不得重复，二者共同防止握手被重放。

use std::fmt;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

/// token 长度（HMAC-SHA256 输出）。
pub const TOKEN_LENGTH: usize = 32;

/// 鉴权初始化错误。
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("shared secret must not be empty")]
    EmptySecret,
}

/// 基于共享密钥的握手鉴权器。
#[derive(Clone)]
pub struct Authenticator {
    key: Vec<u8>,
}

impl Authenticator {
    /// 使用共享密钥构造鉴权器。空密钥会被拒绝。
    pub fn new(secret: impl AsRef<[u8]>) -> Result<Self, CryptoError> {
        let secret = secret.as_ref();
        if secret.is_empty() {
            return Err(CryptoError::EmptySecret);
        }
        Ok(Self {
            key: secret.to_vec(),
        })
    }

    /// 计算 `data` 的 HMAC-SHA256 签名。
    pub fn sign(&self, data: &[u8]) -> [u8; TOKEN_LENGTH] {
        let mut mac =
            HmacSha256::new_from_slice(&self.key).expect("HMAC-SHA256 accepts keys of any length");
        mac.update(data);
        let digest = mac.finalize().into_bytes();
        let mut token = [0u8; TOKEN_LENGTH];
        token.copy_from_slice(&digest);
        token
    }

    /// 以常数时间比较校验 `data` 的签名。
    pub fn verify(&self, data: &[u8], token: &[u8]) -> bool {
        let expected = self.sign(data);
        expected.as_slice().ct_eq(token).into()
    }
}

impl fmt::Debug for Authenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authenticator")
            .field("key", &"[redacted]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_secret() {
        assert_eq!(
            Authenticator::new("").unwrap_err(),
            CryptoError::EmptySecret
        );
    }

    #[test]
    fn sign_is_deterministic_and_has_fixed_length() {
        let authenticator = Authenticator::new("secret").unwrap();
        let first = authenticator.sign(b"data");
        let second = authenticator.sign(b"data");
        assert_eq!(first, second);
        assert_eq!(first.len(), TOKEN_LENGTH);
    }

    #[test]
    fn sign_depends_on_data_and_key() {
        let authenticator = Authenticator::new("secret").unwrap();
        let other = Authenticator::new("other-secret").unwrap();
        assert_ne!(
            authenticator.sign(b"data"),
            authenticator.sign(b"other-data")
        );
        assert_ne!(authenticator.sign(b"data"), other.sign(b"data"));
    }

    #[test]
    fn verify_accepts_valid_token() {
        let authenticator = Authenticator::new("secret").unwrap();
        let token = authenticator.sign(b"data");
        assert!(authenticator.verify(b"data", &token));
    }

    #[test]
    fn verify_rejects_invalid_tokens() {
        let authenticator = Authenticator::new("secret").unwrap();
        let token = authenticator.sign(b"data");
        assert!(!authenticator.verify(b"tampered", &token));
        assert!(!authenticator.verify(b"data", &[0u8; TOKEN_LENGTH]));
        assert!(!authenticator.verify(b"data", &token[..TOKEN_LENGTH - 1]));
        assert!(!authenticator.verify(b"data", &[]));
    }
}
