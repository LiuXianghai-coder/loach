//! TLS 传输加密配置。
//!
//! 客户端固定信任（pin）服务端证书，不依赖 CA 或域名：双方只需共享同一份
//! 服务端证书 PEM。服务端提供证书链与私钥；TLS 层负责加密与防篡改，客户端
//! 身份仍由隧道握手的 HMAC token 认证。

use std::{fs, path::Path, sync::Arc};

use anyhow::{Context, Result, bail};
use rustls::{
    ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature},
    pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
        ServerName, UnixTime,
    },
};

/// 客户端 TLS 配置：连接参数与固定的服务端证书。
#[derive(Clone)]
pub struct ClientTls {
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
}

impl ClientTls {
    /// 从固定信任的服务端证书创建客户端 TLS 配置。
    pub fn load(cert_path: &Path, server_name: &str) -> Result<Self> {
        Ok(Self {
            config: client_config(cert_path)?,
            server_name: parse_server_name(server_name)?,
        })
    }

    /// TLS 客户端连接配置。
    pub fn config(&self) -> Arc<ClientConfig> {
        Arc::clone(&self.config)
    }

    /// 握手使用的 SNI。证书固定校验本身不依赖该名字。
    pub fn server_name(&self) -> ServerName<'static> {
        self.server_name.clone()
    }
}

/// 从 PEM 证书链与私钥创建服务端 TLS 配置。
pub fn server_config(cert_path: &Path, key_path: &Path) -> Result<Arc<ServerConfig>> {
    let certificates = load_certificates(cert_path)?;
    let key = load_private_key(key_path)?;
    let provider = crypto_provider();
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("failed to configure TLS protocol versions")?
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .context("invalid TLS certificate chain or private key")?;
    Ok(Arc::new(config))
}

/// 创建客户端 TLS 配置，并固定信任 `cert_path` 中的第一张证书。
///
/// 固定校验意味着证书可以自签名、CN/SAN 也不需要匹配服务端地址；轮换证书
/// 时必须同步更新所有客户端。
pub fn client_config(cert_path: &Path) -> Result<Arc<ClientConfig>> {
    let expected = load_certificates(cert_path)?
        .into_iter()
        .next()
        .context("TLS certificate file contains no certificate")?;
    let provider = crypto_provider();
    let verifier = Arc::new(PinnedCertificateVerifier {
        expected,
        provider: Arc::clone(&provider),
    });
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("failed to configure TLS protocol versions")?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// 解析 TLS SNI。证书固定校验本身不依赖名字，但握手必须提供一个 ServerName。
pub fn parse_server_name(value: &str) -> Result<ServerName<'static>> {
    let value = value.trim();
    if value.is_empty() {
        bail!("TLS server name must not be empty");
    }
    ServerName::try_from(value.to_owned())
        .with_context(|| format!("invalid TLS server name `{value}`"))
}

// ring 提供者不支持后量子算法，因此该构造函数被 rustls 标记为 deprecated；
// 对本项目（自签名证书固定 + TLS 1.2/1.3）没有影响。
#[allow(deprecated)]
fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn load_certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let contents = fs::read(path)
        .with_context(|| format!("failed to read TLS certificate `{}`", path.display()))?;
    let blocks = pem::parse_many(&contents)
        .with_context(|| format!("failed to parse TLS certificate `{}`", path.display()))?;
    let certificates: Vec<CertificateDer<'static>> = blocks
        .into_iter()
        .filter(|block| block.tag() == "CERTIFICATE")
        .map(|block| CertificateDer::from(block.contents().to_vec()))
        .collect();
    if certificates.is_empty() {
        bail!(
            "TLS certificate file `{}` contains no CERTIFICATE block",
            path.display()
        );
    }
    Ok(certificates)
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let contents = fs::read(path)
        .with_context(|| format!("failed to read TLS private key `{}`", path.display()))?;
    let blocks = pem::parse_many(&contents)
        .with_context(|| format!("failed to parse TLS private key `{}`", path.display()))?;
    for block in blocks {
        let key = match block.tag() {
            "PRIVATE KEY" => {
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(block.contents().to_vec()))
            }
            "RSA PRIVATE KEY" => {
                PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(block.contents().to_vec()))
            }
            "EC PRIVATE KEY" => {
                PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(block.contents().to_vec()))
            }
            _ => continue,
        };
        return Ok(key);
    }
    bail!(
        "TLS private key file `{}` contains no unencrypted PRIVATE KEY block",
        path.display()
    )
}

/// 只信任固定证书的校验器。
#[derive(Debug)]
struct PinnedCertificateVerifier {
    expected: CertificateDer<'static>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedCertificateVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() == self.expected.as_ref() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "server certificate does not match the pinned certificate".to_owned(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use super::*;

    const TEST_CERT: &str = include_str!("../../testdata/tls/server.crt");
    const TEST_KEY: &str = include_str!("../../testdata/tls/server.key");
    const OTHER_CERT: &str = include_str!("../../testdata/tls/other.crt");

    fn write(path: &Path, contents: &str) {
        fs::write(path, contents).unwrap();
    }

    fn fixtures() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
        let directory = tempfile::tempdir().unwrap();
        let cert = directory.path().join("server.crt");
        let key = directory.path().join("server.key");
        write(&cert, TEST_CERT);
        write(&key, TEST_KEY);
        (directory, cert, key)
    }

    #[test]
    fn loads_server_and_client_configs() {
        let (_directory, cert, key) = fixtures();
        assert!(server_config(&cert, &key).is_ok());
        assert!(client_config(&cert).is_ok());
        assert!(ClientTls::load(&cert, "loach").is_ok());
    }

    #[test]
    fn rejects_invalid_files_and_names() {
        let directory = tempfile::tempdir().unwrap();
        let empty = directory.path().join("empty.crt");
        write(&empty, "not a certificate");
        assert!(client_config(&empty).is_err());

        let (_directory, cert, key) = fixtures();
        let wrong_key = directory.path().join("wrong.key");
        write(&wrong_key, "not a key");
        assert!(server_config(&cert, &wrong_key).is_err());

        assert!(parse_server_name("  ").is_err());
        assert!(parse_server_name("bad name").is_err());
        assert!(key.exists());
    }

    #[tokio::test]
    async fn tls_roundtrip_with_pinned_certificate() {
        let (_directory, cert, key) = fixtures();
        let acceptor = TlsAcceptor::from(server_config(&cert, &key).unwrap());
        let connector = TlsConnector::from(client_config(&cert).unwrap());
        let name = parse_server_name("loach").unwrap();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let server = tokio::spawn(async move {
            let mut stream = acceptor.accept(server_io).await.unwrap();
            let mut buffer = [0u8; 4];
            stream.read_exact(&mut buffer).await.unwrap();
            stream.write_all(&buffer).await.unwrap();
            stream.flush().await.unwrap();
        });

        let mut stream = connector.connect(name, client_io).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        stream.flush().await.unwrap();
        let mut echoed = [0u8; 4];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ping");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_server_with_unpinned_certificate() {
        let directory = tempfile::tempdir().unwrap();
        let cert = directory.path().join("server.crt");
        let key = directory.path().join("server.key");
        write(&cert, TEST_CERT);
        write(&key, TEST_KEY);
        let other = directory.path().join("other.crt");
        write(&other, OTHER_CERT);

        let acceptor = TlsAcceptor::from(server_config(&cert, &key).unwrap());
        let connector = TlsConnector::from(client_config(&other).unwrap());
        let name = parse_server_name("loach").unwrap();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let server = tokio::spawn(async move { acceptor.accept(server_io).await });
        let result =
            tokio::time::timeout(Duration::from_secs(5), connector.connect(name, client_io))
                .await
                .expect("TLS handshake should finish");
        assert!(result.is_err(), "unpinned certificate must be rejected");
        server.abort();
    }
}
