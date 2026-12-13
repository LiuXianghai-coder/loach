//! 隧道连接上的 yamux 多路复用。
//!
//! 客户端与服务端只建立少量长连接，所有代理会话（TCP、DNS、ICMP）都是
//! 连接上的一条逻辑 stream。这样每条新会话不需要重新握手 TCP 与 HMAC，
//! 也大幅减少了服务端的文件描述符与 TIME_WAIT。
//!
//! 客户端在 TCP 建立后先发送固定前言（魔数 + 协议版本），服务端据此区分
//! 端口扫描、HTTP/TLS 误连与旧版客户端，然后再进入 yamux 帧解析。

use std::{
    future::poll_fn,
    io,
    task::{Context, Poll},
    time::Duration,
};

use futures_io::{AsyncRead, AsyncWrite};
use socket2::{SockRef, TcpKeepalive};
use thiserror::Error;
use tokio::{
    io::{AsyncRead as TokioAsyncRead, AsyncReadExt, AsyncWrite as TokioAsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::{mpsc, oneshot},
    time::timeout,
};
use tokio_util::compat::TokioAsyncReadCompatExt;
use tracing::debug;
use yamux::{Config, Connection, ConnectionError, Mode};

use crate::protocol::PROTOCOL_VERSION;

/// 隧道底层的异步字节流：明文 TCP 或 TLS。
///
/// 客户端与服务端都可能持有 `TcpStream` 或 `TlsStream<TcpStream>`，用这个
/// trait 对象在运行期统一类型。
pub trait TunnelIo: TokioAsyncRead + TokioAsyncWrite + Unpin + Send {}
impl<T> TunnelIo for T where T: TokioAsyncRead + TokioAsyncWrite + Unpin + Send {}

/// 多路复用前言魔数。
pub const MUX_MAGIC: [u8; 5] = *b"LOACH";

/// 多路复用前言长度：魔数 + 协议版本。
pub const MUX_PREFACE_LENGTH: usize = 6;

/// 服务端前言长度：魔数 + 协议版本 + 能力位。
pub const MUX_SERVER_PREFACE_LENGTH: usize = MUX_PREFACE_LENGTH + 1;

/// 服务端具备 IPv6 出口。
pub const MUX_CAP_IPV6: u8 = 0x01;

/// 服务端在 mux 前言中声明的能力。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MuxCapabilities {
    bits: u8,
}

impl MuxCapabilities {
    /// 不具备任何可选能力。
    pub const fn none() -> Self {
        Self { bits: 0 }
    }

    /// 声明具备 IPv6 出口。
    pub const fn with_ipv6(self) -> Self {
        Self {
            bits: self.bits | MUX_CAP_IPV6,
        }
    }

    /// 服务端是否具备 IPv6 出口。
    pub const fn ipv6(self) -> bool {
        self.bits & MUX_CAP_IPV6 != 0
    }

    fn from_bits(bits: u8) -> Self {
        Self { bits }
    }

    fn bits(self) -> u8 {
        self.bits
    }
}

/// 每条隧道连接允许的最大逻辑 stream 数。
///
/// yamux 对「尚未被对端确认」的出站 stream 有 256 个的积压上限。把上限
/// 限制在 256，可以让新建 stream 永远即时完成，不会在连接驱动里等待 ACK。
pub const MAX_MUX_STREAMS: usize = 256;

/// 默认的最大 stream 数。
pub const DEFAULT_MUX_STREAMS: usize = MAX_MUX_STREAMS;

/// 客户端连接池默认大小。
pub const DEFAULT_MUX_CONNECTIONS: usize = 4;

/// 客户端连接池允许的最大连接数。
pub const MAX_MUX_CONNECTIONS: usize = 64;

const OPEN_REQUEST_BUFFER: usize = 32;
/// 等待服务端返回能力前言的超时时间。
const PREFACE_TIMEOUT: Duration = Duration::from_secs(5);
/// 隧道连接空闲多久后开始发送 TCP keepalive 探测。
const TCP_KEEPALIVE_TIME: Duration = Duration::from_secs(60);
/// 两次 keepalive 探测之间的间隔。
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);

/// 重新导出 yamux 的 stream 类型，调用方不必直接依赖 yamux。
pub use yamux::Stream as MuxStream;

/// 前言解析错误。
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PrefaceError {
    /// 魔数不匹配：不是 Loach 多路复用连接。
    #[error("not a Loach mux connection: magic mismatch")]
    InvalidMagic,
    /// 魔数匹配，但协议版本与服务端不一致。
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),
}

/// 生成客户端连接前言。
pub fn encode_preface() -> [u8; MUX_PREFACE_LENGTH] {
    let mut preface = [0u8; MUX_PREFACE_LENGTH];
    preface[..MUX_MAGIC.len()].copy_from_slice(&MUX_MAGIC);
    preface[MUX_MAGIC.len()] = PROTOCOL_VERSION;
    preface
}

/// 解析连接前言并返回对端协议版本。
pub fn decode_preface(preface: &[u8]) -> Result<u8, PrefaceError> {
    if preface.len() != MUX_PREFACE_LENGTH || preface[..MUX_MAGIC.len()] != MUX_MAGIC[..] {
        return Err(PrefaceError::InvalidMagic);
    }
    let version = preface[MUX_MAGIC.len()];
    if version != PROTOCOL_VERSION {
        return Err(PrefaceError::UnsupportedVersion(version));
    }
    Ok(version)
}

/// 生成服务端在读取客户端前言后返回的能力前言。
pub fn encode_server_preface(capabilities: MuxCapabilities) -> [u8; MUX_SERVER_PREFACE_LENGTH] {
    let mut preface = [0u8; MUX_SERVER_PREFACE_LENGTH];
    preface[..MUX_MAGIC.len()].copy_from_slice(&MUX_MAGIC);
    preface[MUX_MAGIC.len()] = PROTOCOL_VERSION;
    preface[MUX_MAGIC.len() + 1] = capabilities.bits();
    preface
}

/// 解析服务端能力前言。
pub fn decode_server_preface(preface: &[u8]) -> Result<MuxCapabilities, PrefaceError> {
    if preface.len() != MUX_SERVER_PREFACE_LENGTH || preface[..MUX_MAGIC.len()] != MUX_MAGIC[..] {
        return Err(PrefaceError::InvalidMagic);
    }
    let version = preface[MUX_MAGIC.len()];
    if version != PROTOCOL_VERSION {
        return Err(PrefaceError::UnsupportedVersion(version));
    }
    Ok(MuxCapabilities::from_bits(preface[MUX_MAGIC.len() + 1]))
}

/// 配置长连接：关闭 Nagle，并启用心跳较短的 TCP keepalive。
///
/// yamux 本身会在有数据往来时测量 RTT，但空闲连接不会主动探测；这里用
/// 系统 keepalive 发现已经消失的客户端/NAT 映射，避免 mux 连接长期残留。
pub fn configure_tcp_stream(stream: &TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let socket = SockRef::from(stream);
    socket.set_keepalive(true)?;
    socket.set_tcp_keepalive(
        &TcpKeepalive::new()
            .with_time(TCP_KEEPALIVE_TIME)
            .with_interval(TCP_KEEPALIVE_INTERVAL),
    )?;
    Ok(())
}

/// 构造 yamux 配置。
///
/// `max_streams` 必须位于 `1..=MAX_MUX_STREAMS`；配置文件校验会保证这一点。
pub fn yamux_config(max_streams: usize) -> Config {
    assert!(
        (1..=MAX_MUX_STREAMS).contains(&max_streams),
        "max_streams must be in 1..={MAX_MUX_STREAMS}"
    );
    let mut config = Config::default();
    config.set_max_num_streams(max_streams);
    // 与转发层的 64 KiB 读块对齐，减少 yamux 数据帧数量和连接驱动的调度次数。
    config.set_split_send_size(64 * 1024);
    config
}

/// 客户端多路复用连接。
///
/// `open_stream` 可以并发调用：连接由后台任务独占驱动，请求通过 channel
/// 串行进入 yamux，避免多个任务同时可变借用同一个 `Connection`。
pub struct MuxClient {
    requests: mpsc::Sender<OpenRequest>,
    capabilities: MuxCapabilities,
}

impl MuxClient {
    /// 发送前言、读取服务端能力前言并启动多路复用连接。
    pub async fn connect<T>(mut socket: T, max_streams: usize) -> Result<Self, MuxError>
    where
        T: TokioAsyncRead + TokioAsyncWrite + Unpin + Send + 'static,
    {
        socket
            .write_all(&encode_preface())
            .await
            .map_err(MuxError::Preface)?;
        socket.flush().await.map_err(MuxError::Preface)?;

        let mut server_preface = [0u8; MUX_SERVER_PREFACE_LENGTH];
        timeout(PREFACE_TIMEOUT, socket.read_exact(&mut server_preface))
            .await
            .map_err(|_| MuxError::PrefaceTimeout)?
            .map_err(MuxError::ReadPreface)?;
        let capabilities =
            decode_server_preface(&server_preface).map_err(MuxError::ServerPreface)?;

        let connection = Connection::new(
            TokioAsyncReadCompatExt::compat(socket),
            yamux_config(max_streams),
            Mode::Client,
        );
        let (requests, receiver) = mpsc::channel(OPEN_REQUEST_BUFFER);
        tokio::spawn(drive(connection, receiver));
        Ok(Self {
            requests,
            capabilities,
        })
    }

    /// 服务端在 mux 前言中声明的能力。
    pub fn capabilities(&self) -> MuxCapabilities {
        self.capabilities
    }

    /// 在连接上打开一条新的逻辑 stream。
    pub async fn open_stream(&self) -> Result<MuxStream, MuxError> {
        let (reply, response) = oneshot::channel();
        self.requests
            .send(OpenRequest { reply })
            .await
            .map_err(|_| MuxError::Closed)?;
        response
            .await
            .map_err(|_| MuxError::Closed)?
            .map_err(MuxError::Open)
    }
}

/// 服务端多路复用连接。
pub struct MuxServer<T> {
    connection: Connection<T>,
}

impl<T> MuxServer<T>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    /// 在前言已校验的 `socket` 上创建多路复用连接。
    pub fn new(socket: T, max_streams: usize) -> Self {
        Self {
            connection: Connection::new(socket, yamux_config(max_streams), Mode::Server),
        }
    }

    /// 等待下一条入站 stream。
    ///
    /// 返回 `None` 表示底层连接已正常关闭。
    pub async fn next_stream(&mut self) -> Option<Result<MuxStream, ConnectionError>> {
        poll_fn(|cx| self.connection.poll_next_inbound(cx)).await
    }
}

/// 多路复用连接错误。
#[derive(Debug, Error)]
pub enum MuxError {
    /// 发送前言失败。
    #[error("failed to write mux preface: {0}")]
    Preface(#[source] io::Error),
    /// 读取服务端能力前言失败。
    #[error("failed to read server mux preface (server may be an older version): {0}")]
    ReadPreface(#[source] io::Error),
    /// 等待服务端能力前言超时。
    #[error("timed out waiting for server mux preface")]
    PrefaceTimeout,
    /// 服务端能力前言无效或版本不匹配。
    #[error("invalid server mux preface: {0}")]
    ServerPreface(#[source] PrefaceError),
    /// 连接已关闭，无法再打开 stream。
    #[error("mux connection closed")]
    Closed,
    /// yamux 拒绝打开 stream。
    #[error("failed to open mux stream: {0}")]
    Open(#[source] ConnectionError),
}

impl MuxError {
    /// 是否表示底层连接已经不可用。
    pub fn is_closed(&self) -> bool {
        matches!(self, MuxError::Closed) || matches!(self, MuxError::Open(ConnectionError::Closed))
    }
}

struct OpenRequest {
    reply: oneshot::Sender<Result<MuxStream, ConnectionError>>,
}

enum DriverEvent {
    Opened(OpenRequest, Result<MuxStream, ConnectionError>),
    Inbound(MuxStream),
    Failed(ConnectionError),
    Closed,
    Shutdown,
}

async fn drive<T>(mut connection: Connection<T>, mut requests: mpsc::Receiver<OpenRequest>)
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let mut pending: Option<OpenRequest> = None;
    loop {
        match poll_fn(|cx| poll_driver(cx, &mut connection, &mut requests, &mut pending)).await {
            DriverEvent::Opened(request, result) => {
                let _ = request.reply.send(result);
            }
            // 服务端不会主动打开 stream；收到时直接丢弃，避免连接被阻塞。
            DriverEvent::Inbound(stream) => {
                debug!("服务端主动打开了 mux stream，已丢弃");
                drop(stream);
            }
            DriverEvent::Failed(error) => {
                debug!(%error, "mux 连接异常结束");
                break;
            }
            DriverEvent::Closed | DriverEvent::Shutdown => break,
        }
    }
    drop(pending);
}

fn poll_driver<T>(
    cx: &mut Context<'_>,
    connection: &mut Connection<T>,
    requests: &mut mpsc::Receiver<OpenRequest>,
    pending: &mut Option<OpenRequest>,
) -> Poll<DriverEvent>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    // `poll_new_outbound` 可能因为 ACK 积压返回 Pending；此时保留请求，
    // 继续驱动入站方向，等对端 ACK 后再重试。
    if let Some(request) = pending.take() {
        match connection.poll_new_outbound(cx) {
            Poll::Ready(result) => return Poll::Ready(DriverEvent::Opened(request, result)),
            Poll::Pending => *pending = Some(request),
        }
    }

    if pending.is_none() {
        match requests.poll_recv(cx) {
            Poll::Ready(Some(request)) => match connection.poll_new_outbound(cx) {
                Poll::Ready(result) => return Poll::Ready(DriverEvent::Opened(request, result)),
                Poll::Pending => *pending = Some(request),
            },
            Poll::Ready(None) => return Poll::Ready(DriverEvent::Shutdown),
            Poll::Pending => {}
        }
    }

    match connection.poll_next_inbound(cx) {
        Poll::Ready(Some(Ok(stream))) => Poll::Ready(DriverEvent::Inbound(stream)),
        Poll::Ready(Some(Err(error))) => Poll::Ready(DriverEvent::Failed(error)),
        Poll::Ready(None) => Poll::Ready(DriverEvent::Closed),
        Poll::Pending => Poll::Pending,
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::timeout,
    };
    use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

    use super::*;

    #[test]
    fn preface_roundtrip() {
        let preface = encode_preface();
        assert_eq!(&preface[..MUX_MAGIC.len()], &MUX_MAGIC);
        assert_eq!(decode_preface(&preface).unwrap(), PROTOCOL_VERSION);
    }

    #[test]
    fn server_preface_roundtrip() {
        let capabilities = MuxCapabilities::none().with_ipv6();
        let preface = encode_server_preface(capabilities);
        assert_eq!(preface.len(), MUX_SERVER_PREFACE_LENGTH);
        assert_eq!(decode_server_preface(&preface).unwrap(), capabilities);
        assert!(capabilities.ipv6());
        assert!(!MuxCapabilities::none().ipv6());
        assert_eq!(
            decode_server_preface(&[0u8; MUX_SERVER_PREFACE_LENGTH]),
            Err(PrefaceError::InvalidMagic)
        );
    }

    #[test]
    fn rejects_non_tunnel_preface() {
        assert_eq!(
            decode_preface(b"GET / ").unwrap_err(),
            PrefaceError::InvalidMagic
        );
        assert_eq!(
            decode_preface(&[0u8; MUX_PREFACE_LENGTH]).unwrap_err(),
            PrefaceError::InvalidMagic
        );
        assert_eq!(
            decode_preface(b"LOACH").unwrap_err(),
            PrefaceError::InvalidMagic
        );
    }

    #[test]
    fn rejects_unsupported_preface_version() {
        let mut preface = encode_preface();
        preface[MUX_MAGIC.len()] = PROTOCOL_VERSION.wrapping_add(1);
        assert_eq!(
            decode_preface(&preface).unwrap_err(),
            PrefaceError::UnsupportedVersion(PROTOCOL_VERSION.wrapping_add(1))
        );
    }

    #[tokio::test]
    async fn configures_tcp_nodelay_and_keepalive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });

        let stream = TcpStream::connect(address).await.unwrap();
        configure_tcp_stream(&stream).unwrap();
        assert!(stream.nodelay().unwrap());
        assert!(SockRef::from(&stream).keepalive().unwrap());

        accept.await.unwrap();
    }

    #[tokio::test]
    async fn client_opens_multiple_streams_over_one_connection() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let accepted = Arc::new(AtomicUsize::new(0));
        let server_accepted = Arc::clone(&accepted);

        let server = tokio::spawn(async move {
            let mut server_io = server_io;
            let mut preface = [0u8; MUX_PREFACE_LENGTH];
            server_io.read_exact(&mut preface).await.unwrap();
            assert_eq!(decode_preface(&preface).unwrap(), PROTOCOL_VERSION);
            server_io
                .write_all(&encode_server_preface(MuxCapabilities::none().with_ipv6()))
                .await
                .unwrap();
            server_io.flush().await.unwrap();

            let mut mux = MuxServer::new(TokioAsyncReadCompatExt::compat(server_io), 8);
            while let Some(stream) = mux.next_stream().await {
                server_accepted.fetch_add(1, Ordering::Relaxed);
                let mut stream = FuturesAsyncReadCompatExt::compat(stream.unwrap());
                tokio::spawn(async move {
                    let mut buffer = [0u8; 4];
                    stream.read_exact(&mut buffer).await.unwrap();
                    stream.write_all(&buffer).await.unwrap();
                    stream.flush().await.unwrap();
                });
            }
        });

        let client = MuxClient::connect(client_io, 8).await.unwrap();
        for payload in [b"ping", b"pong"] {
            let mut stream = FuturesAsyncReadCompatExt::compat(client.open_stream().await.unwrap());
            stream.write_all(payload).await.unwrap();
            stream.flush().await.unwrap();

            let mut echoed = [0u8; 4];
            timeout(Duration::from_secs(2), stream.read_exact(&mut echoed))
                .await
                .expect("echo timed out")
                .unwrap();
            assert_eq!(&echoed, payload);
        }

        assert_eq!(accepted.load(Ordering::Relaxed), 2);
        server.abort();
        let _ = server.await;
    }
}
