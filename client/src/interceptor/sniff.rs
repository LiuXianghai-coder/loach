//! 应用层域名识别与首包回放。
//!
//! `exclude_domains` 不再按目标 IP 绕过，而是在连接建立后读取首个应用层
//! 请求，识别 HTTP Host / 请求行中的 URL，或 TLS ClientHello 的 SNI。识
//! 别出的字节会通过 [`PrefixedStream`] 原样交还给后续转发，不会丢失。

use std::{
    pin::Pin,
    task::{Context, Poll},
    time::{Duration, Instant},
};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

/// 首包识别最多缓存多少字节。
pub(super) const MAX_SNIFF_BYTES: usize = 16 * 1024;

/// 识别结果：首包字节（必须原样转发）以及识别出的域名。
#[derive(Debug)]
pub(super) struct Sniffed {
    pub prefix: Vec<u8>,
    pub domain: Option<String>,
}

/// 读取首个应用层请求并尝试识别域名。
///
/// - HTTP：解析请求行中的绝对 URL 或 CONNECT 目标，否则等待完整请求头后
///   读取 `Host`；
/// - HTTPS：等待完整 TLS 记录后解析 ClientHello 的 SNI；
/// - 其他协议：首个字节不匹配时立即返回，不等待超时。
///
/// 超时后返回已经读到的字节，调用方按隧道转发。
pub(super) async fn sniff_initial<S>(stream: &mut S, max_wait: Duration) -> Sniffed
where
    S: AsyncRead + Unpin,
{
    let deadline = Instant::now() + max_wait;
    let mut prefix = Vec::new();
    let mut chunk = [0u8; 4096];

    loop {
        match classify(&prefix) {
            Classify::Done(domain) => return Sniffed { prefix, domain },
            Classify::NeedMore => {}
        }
        if prefix.len() >= MAX_SNIFF_BYTES {
            return Sniffed {
                prefix,
                domain: None,
            };
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(read)) => prefix.extend_from_slice(&chunk[..read]),
        }
    }

    let domain = match classify(&prefix) {
        Classify::Done(domain) => domain,
        Classify::NeedMore => None,
    };
    Sniffed { prefix, domain }
}

pub(super) enum Classify {
    NeedMore,
    Done(Option<String>),
}

/// 对已经读到的字节做增量识别。
///
/// 隧道建立后，如果首包没有在 [`sniff_initial`] 的等待窗口内到达，调用方
/// 可以继续用它在首个上行数据到达时判断是否需要改走直连。
pub(super) fn classify(buffer: &[u8]) -> Classify {
    if buffer.is_empty() {
        return Classify::NeedMore;
    }
    if let Some(result) = classify_tls(buffer) {
        return result;
    }
    classify_http(buffer)
}

/// 缓冲区以 TLS 握手记录开头时返回 `Some`；否则返回 `None` 交给 HTTP。
///
/// TLS 允许一个握手消息跨多个记录，部分客户端也会把 ClientHello 拆成多个
/// 记录发送；这里把连续的握手记录拼接起来，等 ClientHello 完整后再解析 SNI。
fn classify_tls(buffer: &[u8]) -> Option<Classify> {
    if buffer[0] != 0x16 {
        return None;
    }
    let mut offset = 0usize;
    let mut handshake = Vec::new();
    loop {
        if buffer.len() < offset + 5 {
            return Some(Classify::NeedMore);
        }
        // 握手消息还没收完整就出现其他类型的记录：无法继续拼接。
        if buffer[offset] != 0x16 || buffer[offset + 1] != 0x03 {
            return Some(Classify::Done(None));
        }
        let record_len = usize::from(u16::from_be_bytes([buffer[offset + 3], buffer[offset + 4]]));
        let end = offset + 5 + record_len;
        if end > MAX_SNIFF_BYTES || handshake.len() + record_len > MAX_SNIFF_BYTES {
            return Some(Classify::Done(None));
        }
        if buffer.len() < end {
            return Some(Classify::NeedMore);
        }
        handshake.extend_from_slice(&buffer[offset + 5..end]);
        offset = end;

        if handshake.len() >= 4 {
            if handshake[0] != 0x01 {
                // 首个握手消息不是 ClientHello，不会再出现 SNI。
                return Some(Classify::Done(None));
            }
            let Some(hello_len) = read_u24(&handshake[1..4]) else {
                return Some(Classify::Done(None));
            };
            let total = 4 + hello_len;
            if total > MAX_SNIFF_BYTES {
                return Some(Classify::Done(None));
            }
            if handshake.len() >= total {
                return Some(Classify::Done(client_hello_server_name(
                    &handshake[..total],
                )));
            }
        }

        if offset == buffer.len() {
            // 已读记录都消费完，ClientHello 仍未完整。
            return Some(Classify::NeedMore);
        }
    }
}

const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"PUT ",
    b"HEAD ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
];
const HTTP2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

fn classify_http(buffer: &[u8]) -> Classify {
    // HTTP/2 明文前言没有 Host，直接按隧道转发。
    if buffer.starts_with(HTTP2_PREFACE) {
        return Classify::Done(None);
    }
    if HTTP2_PREFACE.starts_with(buffer) {
        return Classify::NeedMore;
    }

    let is_method_prefix = HTTP_METHODS.iter().any(|method| method.starts_with(buffer));
    if is_method_prefix {
        return Classify::NeedMore;
    }
    if !HTTP_METHODS.iter().any(|method| buffer.starts_with(method)) {
        return Classify::Done(None);
    }

    let Some(line_end) = buffer.iter().position(|byte| *byte == b'\n') else {
        return if buffer.len() >= MAX_SNIFF_BYTES {
            Classify::Done(None)
        } else {
            Classify::NeedMore
        };
    };
    let line = &buffer[..line_end];
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let mut parts = line
        .split(|byte| *byte == b' ')
        .filter(|part| !part.is_empty());
    let Some(method) = parts.next() else {
        return Classify::Done(None);
    };
    let Some(target) = parts.next() else {
        return Classify::Done(None);
    };

    // CONNECT example.com:443 HTTP/1.1
    if method.eq_ignore_ascii_case(b"CONNECT") {
        let host = normalize_host(std::str::from_utf8(target).unwrap_or_default());
        return Classify::Done((!host.is_empty()).then_some(host));
    }

    // GET http://example.com/path HTTP/1.1
    if let Some(host) = absolute_uri_host(target) {
        return Classify::Done((!host.is_empty()).then_some(host));
    }

    // 普通请求：等待完整请求头后读取 Host。
    let headers_complete = buffer.windows(4).any(|window| window == b"\r\n\r\n")
        || buffer.windows(2).any(|window| window == b"\n\n");
    if !headers_complete {
        return if buffer.len() >= MAX_SNIFF_BYTES {
            Classify::Done(None)
        } else {
            Classify::NeedMore
        };
    }
    Classify::Done(http_host(buffer))
}

fn absolute_uri_host(target: &[u8]) -> Option<String> {
    let rest = if target
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"http://"))
    {
        &target[7..]
    } else if target
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"https://"))
    {
        &target[8..]
    } else {
        return None;
    };
    let end = rest
        .iter()
        .position(|byte| matches!(byte, b'/' | b'?' | b'#'))
        .unwrap_or(rest.len());
    let authority = &rest[..end];
    let authority = authority
        .rsplit(|byte| *byte == b'@')
        .next()
        .unwrap_or(authority);
    let authority = std::str::from_utf8(authority).ok()?;
    Some(normalize_host(authority))
}

/// 从 HTTP 请求头中提取 `Host`。
pub(super) fn http_host(payload: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(payload).ok()?;
    if !is_http_request_text(text) {
        return None;
    }
    for line in text.split('\n').skip(1) {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("host") {
            return Some(normalize_host(value.trim()));
        }
    }
    None
}

fn is_http_request_text(text: &str) -> bool {
    const METHODS: [&str; 9] = [
        "GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE ",
    ];
    text.starts_with("HTTP/") || METHODS.iter().any(|method| text.starts_with(method))
}

/// 去掉 Host 中的端口与 IPv6 方括号。
fn normalize_host(value: &str) -> String {
    let value = if let Some(stripped) = value.strip_prefix('[') {
        stripped.split(']').next().unwrap_or(stripped)
    } else if let Some((host, port)) = value.rsplit_once(':') {
        if port.chars().all(|character| character.is_ascii_digit()) {
            host
        } else {
            value
        }
    } else {
        value
    };
    normalize_domain_name(value)
}

/// 规范化 DNS/HTTP 域名：去掉末尾点并转小写。
pub(super) fn normalize_domain_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// 从单条 TLS 记录中提取 ClientHello 的 SNI。
pub(super) fn tls_server_name(payload: &[u8]) -> Option<String> {
    if payload.len() < 5 || payload[0] != 0x16 || payload[1] != 0x03 {
        return None;
    }
    let record_len = usize::from(u16::from_be_bytes([payload[3], payload[4]]));
    let record = payload.get(5..5 + record_len)?;
    client_hello_server_name(record)
}

/// 从完整的 ClientHello 握手消息中提取 SNI。
fn client_hello_server_name(record: &[u8]) -> Option<String> {
    if record.first().copied()? != 0x01 {
        return None;
    }
    let hello_len = read_u24(record.get(1..4)?)?;
    let hello = record.get(4..4 + hello_len)?;

    let mut offset = 34; // version(2) + random(32)
    let session_len = usize::from(*hello.get(offset)?);
    offset += 1 + session_len;
    let cipher_len = usize::from(read_u16(hello.get(offset..offset + 2)?)?);
    offset += 2 + cipher_len;
    let compression_len = usize::from(*hello.get(offset)?);
    offset += 1 + compression_len;
    let extensions_len = usize::from(read_u16(hello.get(offset..offset + 2)?)?);
    offset += 2;
    let extensions = hello.get(offset..offset + extensions_len)?;

    let mut index = 0;
    while index + 4 <= extensions.len() {
        let extension_type = u16::from_be_bytes([extensions[index], extensions[index + 1]]);
        let extension_len = usize::from(u16::from_be_bytes([
            extensions[index + 2],
            extensions[index + 3],
        ]));
        let data = extensions.get(index + 4..index + 4 + extension_len)?;
        if extension_type == 0 {
            let list_len = usize::from(read_u16(data.get(0..2)?)?);
            let list = data.get(2..2 + list_len)?;
            let mut entry = 0;
            while entry + 3 <= list.len() {
                let name_type = list[entry];
                let name_len = usize::from(u16::from_be_bytes([list[entry + 1], list[entry + 2]]));
                let name = list.get(entry + 3..entry + 3 + name_len)?;
                if name_type == 0 {
                    let name = std::str::from_utf8(name).ok()?;
                    return Some(normalize_domain_name(name));
                }
                entry += 3 + name_len;
            }
        }
        index += 4 + extension_len;
    }
    None
}

fn read_u16(bytes: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(<[u8; 2]>::try_from(bytes).ok()?))
}

fn read_u24(bytes: &[u8]) -> Option<usize> {
    let bytes: [u8; 3] = bytes.try_into().ok()?;
    Some((usize::from(bytes[0]) << 16) | (usize::from(bytes[1]) << 8) | usize::from(bytes[2]))
}

/// 先返回已读取的首包字节，再继续读取底层流。
pub(super) struct PrefixedStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub(super) fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = &self.prefix[self.offset..];
            let read = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..read]);
            self.offset += read;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;

    use super::*;

    fn classify_done(payload: &[u8]) -> Option<String> {
        match classify(payload) {
            Classify::Done(domain) => domain,
            Classify::NeedMore => panic!("expected a decision"),
        }
    }

    fn tls_client_hello(server_name: &str) -> Vec<u8> {
        let name = server_name.as_bytes();
        let mut entry = vec![0u8];
        entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
        entry.extend_from_slice(name);

        let mut extension_data = Vec::new();
        extension_data.extend_from_slice(&(entry.len() as u16).to_be_bytes());
        extension_data.extend_from_slice(&entry);

        let mut extension = vec![0x00, 0x00];
        extension.extend_from_slice(&(extension_data.len() as u16).to_be_bytes());
        extension.extend_from_slice(&extension_data);

        let mut hello = Vec::new();
        hello.extend_from_slice(&[0x03, 0x03]);
        hello.extend_from_slice(&[0u8; 32]);
        hello.push(0);
        hello.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        hello.extend_from_slice(&[0x01, 0x00]);
        hello.extend_from_slice(&(extension.len() as u16).to_be_bytes());
        hello.extend_from_slice(&extension);

        let mut handshake = vec![0x01];
        let len = hello.len();
        handshake.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        handshake.extend_from_slice(&hello);

        let mut record = vec![0x16, 0x03, 0x01];
        let len = handshake.len();
        record.extend_from_slice(&(len as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn extracts_http_host() {
        let request = b"GET /index.html HTTP/1.1\r\nHost: Example.COM:8080\r\n\r\n";
        assert_eq!(classify_done(request).as_deref(), Some("example.com"));
    }

    #[test]
    fn extracts_absolute_uri() {
        let request = b"GET http://example.com/index.html HTTP/1.1\r\nHost: ignored\r\n\r\n";
        assert_eq!(classify_done(request).as_deref(), Some("example.com"));
    }

    #[test]
    fn extracts_connect_authority() {
        let request = b"CONNECT secure.example.com:443 HTTP/1.1\r\n\r\n";
        assert_eq!(
            classify_done(request).as_deref(),
            Some("secure.example.com")
        );
    }

    #[test]
    fn extracts_tls_sni() {
        let hello = tls_client_hello("secure.example.com");
        assert_eq!(classify_done(&hello).as_deref(), Some("secure.example.com"));
    }

    /// 把单条 ClientHello 记录的握手体重新拆成两条记录。
    fn split_tls_record(record: &[u8], split: usize) -> Vec<u8> {
        let handshake = &record[5..];
        let (first, second) = handshake.split_at(split);
        let mut output = Vec::new();
        for part in [first, second] {
            output.extend_from_slice(&[0x16, 0x03, 0x01]);
            output.extend_from_slice(&(part.len() as u16).to_be_bytes());
            output.extend_from_slice(part);
        }
        output
    }

    #[test]
    fn extracts_tls_sni_across_multiple_records() {
        let hello = tls_client_hello("secure.example.com");
        let split_at = 17;
        let split = split_tls_record(&hello, split_at);
        assert!(
            matches!(classify(&split[..5 + split_at]), Classify::NeedMore),
            "partial handshake must wait for more records"
        );
        assert_eq!(classify_done(&split).as_deref(), Some("secure.example.com"));
    }

    #[test]
    fn asks_for_more_until_headers_complete() {
        let partial = b"GET / HTTP/1.1\r\nHost: exa";
        assert!(matches!(classify(partial), Classify::NeedMore));
        let complete = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert_eq!(classify_done(complete).as_deref(), Some("example.com"));
    }

    #[test]
    fn ignores_non_browser_protocols() {
        assert_eq!(classify_done(b"SSH-2.0-OpenSSH_9.0\r\n"), None);
        assert_eq!(classify_done(b"\x00\x00\x00\x00"), None);
    }

    #[tokio::test]
    async fn prefixed_stream_replays_prefix_before_inner_data() {
        let (mut app, local) = tokio::io::duplex(64);
        let mut stream = PrefixedStream::new(b"prefix-".to_vec(), local);
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            app.write_all(b"inner").await.unwrap();
        });
        let mut output = Vec::new();
        stream.read_to_end(&mut output).await.unwrap();
        assert_eq!(&output, b"prefix-inner");
    }

    #[tokio::test]
    async fn sniff_initial_preserves_read_bytes() {
        let (mut app, local) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            app.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .await
                .unwrap();
        });
        let mut local = local;
        let sniffed = sniff_initial(&mut local, Duration::from_secs(1)).await;
        assert_eq!(sniffed.domain.as_deref(), Some("example.com"));
        assert_eq!(
            sniffed.prefix,
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        );
    }
}
