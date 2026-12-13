//! 客户端 yamux 连接池。
//!
//! 所有被拦截的 TCP 连接、DNS 查询与 ICMP 请求都作为逻辑 stream 复用在
//! 少量长连接上。连接按「活跃 stream 数最少」选择；连接数不够时才按需
//! 新建，直到 `mux.connections` 上限。

use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use anyhow::{Context as _, Result, anyhow};
use loach_common::{
    crypto::Authenticator,
    mux::{
        MAX_MUX_CONNECTIONS, MAX_MUX_STREAMS, MUX_SERVER_PREFACE_LENGTH, MuxCapabilities,
        MuxClient, MuxStream, TunnelIo, decode_server_preface, encode_preface,
    },
    protocol::TargetAddr,
    tls::ClientTls,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
    sync::{Mutex, Notify},
    time::timeout,
};
use tokio_rustls::TlsConnector;
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt};
use tracing::debug;

use crate::tunnel::Tunnel;

/// 连接服务端单个地址的超时时间。
const SERVER_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// 等待服务端能力前言的超时时间。
const PREFACE_TIMEOUT: Duration = Duration::from_secs(5);
/// 打开 stream 失败后的重试次数（例如恰好遇到连接关闭）。
const MAX_OPEN_ATTEMPTS: usize = 2;

/// 已建立（可能经 TLS 加密）的隧道传输流。
type TunnelStream = Box<dyn TunnelIo>;

/// 连接池配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MuxOptions {
    /// 与服务端保持的最大 TCP 连接数。
    pub max_connections: usize,
    /// 每条连接允许的最大并发 stream 数。
    pub max_streams: usize,
}

impl MuxOptions {
    /// 使用配置校验后的值构造。
    pub fn new(max_connections: usize, max_streams: usize) -> Self {
        debug_assert!(max_connections > 0 && max_connections <= MAX_MUX_CONNECTIONS);
        debug_assert!((1..=MAX_MUX_STREAMS).contains(&max_streams));
        Self {
            max_connections,
            max_streams,
        }
    }
}

/// 与服务端之间的多路复用连接池。
pub struct MuxPool {
    server_addrs: Vec<SocketAddr>,
    authenticator: Authenticator,
    options: MuxOptions,
    tls: Option<ClientTls>,
    state: Mutex<PoolState>,
    notify: Arc<Notify>,
}

impl MuxPool {
    /// 创建空的连接池；第一条会话到来时才建立 TCP 连接。
    pub fn new(
        server_addrs: Vec<SocketAddr>,
        authenticator: Authenticator,
        options: MuxOptions,
        tls: Option<ClientTls>,
    ) -> Self {
        Self {
            server_addrs,
            authenticator,
            options,
            tls,
            state: Mutex::new(PoolState::default()),
            notify: Arc::new(Notify::new()),
        }
    }

    /// 连接池可同时承载的会话（逻辑 stream）上限。
    ///
    /// 拦截层用它限制并发转发的本地连接数，避免超出池容量后任务无限堆积。
    pub fn capacity(&self) -> usize {
        self.options.max_connections * self.options.max_streams
    }

    /// 打开一条到 `target` 的会话。
    pub async fn connect(&self, target: TargetAddr) -> Result<Tunnel<PooledStream>> {
        let stream = self.open_stream().await?;
        Tunnel::open(stream, target, &self.authenticator).await
    }

    async fn open_stream(&self) -> Result<PooledStream> {
        let mut attempts = 0usize;

        loop {
            // 在检查容量前注册等待者，避免「容量刚释放、通知已错过」的窗口。
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let selection = {
                let mut state = self.state.lock().await;
                let candidate = state
                    .connections
                    .iter()
                    .filter(|connection| {
                        connection.active.load(Ordering::Relaxed) < self.options.max_streams
                    })
                    .min_by_key(|connection| connection.active.load(Ordering::Relaxed))
                    .cloned();

                if let Some(connection) = candidate {
                    let slot =
                        ActiveSlot::new(Arc::clone(&connection.active), Arc::clone(&self.notify));
                    Selection::Use(connection, slot)
                } else if state.connections.len() + state.dialing < self.options.max_connections {
                    state.dialing += 1;
                    Selection::Dial
                } else {
                    Selection::Wait
                }
            };

            match selection {
                Selection::Use(connection, slot) => match connection.client.open_stream().await {
                    Ok(stream) => {
                        return Ok(PooledStream {
                            inner: FuturesAsyncReadCompatExt::compat(stream),
                            _slot: slot,
                        });
                    }
                    Err(error) => {
                        // Drop 归还槽位，即使调用方在等待期间被取消也不会泄漏。
                        drop(slot);
                        if error.is_closed() {
                            self.remove(&connection).await;
                        }
                        attempts += 1;
                        if attempts >= MAX_OPEN_ATTEMPTS {
                            return Err(anyhow!(error)).context("failed to open mux stream");
                        }
                    }
                },
                Selection::Dial => match self.dial().await {
                    Ok(connection) => {
                        let mut state = self.state.lock().await;
                        state.dialing -= 1;
                        state.connections.push(connection);
                        drop(state);
                        // 新连接通常带来很多槽位，唤醒所有等待者重新竞争。
                        self.notify.notify_waiters();
                    }
                    Err(error) => {
                        self.state.lock().await.dialing -= 1;
                        self.notify.notify_waiters();
                        return Err(error).context("failed to connect to server");
                    }
                },
                Selection::Wait => notified.await,
            }
        }
    }

    async fn dial(&self) -> Result<Arc<PooledConnection>> {
        debug!(server = ?self.server_addrs, "建立新的 mux 连接");
        let stream = connect_server(&self.server_addrs).await?;
        loach_common::mux::configure_tcp_stream(&stream)
            .context("failed to configure tunnel socket")?;
        let stream = wrap_tls(stream, self.tls.as_ref()).await?;
        let client = MuxClient::connect(stream, self.options.max_streams)
            .await
            .context("failed to initialize mux connection")?;
        debug!(server = ?self.server_addrs, "mux 连接已建立");
        Ok(Arc::new(PooledConnection {
            client,
            active: Arc::new(AtomicUsize::new(0)),
        }))
    }

    async fn remove(&self, connection: &Arc<PooledConnection>) {
        self.state
            .lock()
            .await
            .connections
            .retain(|candidate| !Arc::ptr_eq(candidate, connection));
        self.notify.notify_waiters();
    }
}

#[derive(Default)]
struct PoolState {
    connections: Vec<Arc<PooledConnection>>,
    /// 正在建立、尚未加入 `connections` 的连接数。
    dialing: usize,
}

struct PooledConnection {
    client: MuxClient,
    active: Arc<AtomicUsize>,
}

enum Selection {
    Use(Arc<PooledConnection>, ActiveSlot),
    Dial,
    Wait,
}

/// 一条已占用的 stream 槽位；销毁时归还计数并唤醒等待者。
///
/// 计数在 `MuxPool::open_stream` 拿到槽位时立即增加，如果后续 `await`
/// 期间 future 被取消，`ActiveSlot` 的 `Drop` 仍会归还槽位。
struct ActiveSlot {
    active: Arc<AtomicUsize>,
    notify: Arc<Notify>,
}

impl ActiveSlot {
    fn new(active: Arc<AtomicUsize>, notify: Arc<Notify>) -> Self {
        active.fetch_add(1, Ordering::Relaxed);
        Self { active, notify }
    }
}

impl Drop for ActiveSlot {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::Relaxed);
        self.notify.notify_one();
    }
}

/// 连接池中的一条 stream；销毁时释放该连接的并发槽位。
pub struct PooledStream {
    inner: Compat<MuxStream>,
    /// 只用于在 Drop 时归还槽位，本身不被读取。
    _slot: ActiveSlot,
}

impl AsyncRead for PooledStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PooledStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// 探测服务端在 mux 前言中声明的能力。
///
/// 必须在安装 TUN 路由之前调用，此时连接走物理网络。任一服务端地址
/// 成功返回能力即可；全部失败时返回 `None`。
pub async fn probe_capabilities(
    server_addrs: &[SocketAddr],
    tls: Option<&ClientTls>,
) -> Option<MuxCapabilities> {
    for addr in server_addrs {
        let Ok(Ok(stream)) = timeout(SERVER_CONNECT_TIMEOUT, TcpStream::connect(addr)).await else {
            continue;
        };
        if loach_common::mux::configure_tcp_stream(&stream).is_err() {
            continue;
        }
        let mut stream = match wrap_tls(stream, tls).await {
            Ok(stream) => stream,
            Err(error) => {
                debug!(%addr, %error, "TLS 握手失败，尝试下一个服务端地址");
                continue;
            }
        };
        if stream.write_all(&encode_preface()).await.is_err() {
            continue;
        }
        if stream.flush().await.is_err() {
            continue;
        }
        let mut preface = [0u8; MUX_SERVER_PREFACE_LENGTH];
        match timeout(PREFACE_TIMEOUT, stream.read_exact(&mut preface)).await {
            Ok(Ok(_)) => match decode_server_preface(&preface) {
                Ok(capabilities) => return Some(capabilities),
                Err(error) => debug!(%addr, %error, "服务端 mux 前言无效"),
            },
            Ok(Err(error)) => debug!(%addr, %error, "读取服务端 mux 前言失败"),
            Err(_) => debug!(%addr, "读取服务端 mux 前言超时"),
        }
    }
    None
}

/// 按配置在 TCP 连接上完成 TLS 握手。
async fn wrap_tls(stream: TcpStream, tls: Option<&ClientTls>) -> Result<TunnelStream> {
    let Some(tls) = tls else {
        return Ok(Box::new(stream));
    };
    let connector = TlsConnector::from(tls.config());
    let stream = timeout(
        SERVER_CONNECT_TIMEOUT,
        connector.connect(tls.server_name(), stream),
    )
    .await
    .context("timed out during TLS handshake with server")?
    .context("TLS handshake with server failed")?;
    Ok(Box::new(stream))
}

async fn connect_server(server_addrs: &[SocketAddr]) -> Result<TcpStream> {
    let mut last_error = None;
    for addr in server_addrs {
        match timeout(SERVER_CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => {
                debug!(%addr, %error, "连接服务端失败，尝试下一个地址");
                last_error = Some(error.to_string());
            }
            Err(_) => {
                debug!(
                    %addr,
                    timeout_secs = SERVER_CONNECT_TIMEOUT.as_secs(),
                    "连接服务端超时，尝试下一个地址"
                );
                last_error = Some(format!("timed out connecting to {addr}"));
            }
        }
    }
    match last_error {
        Some(error) => Err(anyhow!("failed to connect to any server address: {error}")),
        None => Err(anyhow!("no server address configured")),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use futures_util::{SinkExt, StreamExt};
    use loach_common::{
        codec::TunnelCodec,
        mux::{
            MUX_PREFACE_LENGTH, MuxCapabilities, MuxServer, decode_preface, encode_server_preface,
        },
        protocol::{Message, PROTOCOL_VERSION},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::timeout,
    };
    use tokio_util::{
        codec::Framed,
        compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt},
    };

    use super::*;

    #[test]
    fn reports_pool_capacity() {
        let pool = MuxPool::new(
            Vec::new(),
            Authenticator::new("secret").unwrap(),
            MuxOptions::new(3, 8),
            None,
        );
        assert_eq!(pool.capacity(), 24);
    }

    #[tokio::test]
    async fn active_slot_is_released_when_dropped() {
        let active = Arc::new(AtomicUsize::new(0));
        let notify = Arc::new(Notify::new());

        let slot = ActiveSlot::new(Arc::clone(&active), Arc::clone(&notify));
        assert_eq!(active.load(Ordering::Relaxed), 1);

        // 模拟 open_stream 在等待期间被取消：槽位随 guard 一起释放。
        drop(slot);
        assert_eq!(active.load(Ordering::Relaxed), 0);
        assert!(
            timeout(Duration::from_millis(100), notify.notified())
                .await
                .is_ok(),
            "释放槽位后应唤醒等待者"
        );
    }

    async fn send_server_preface(socket: &mut TcpStream) {
        socket
            .write_all(&encode_server_preface(MuxCapabilities::none().with_ipv6()))
            .await
            .unwrap();
        socket.flush().await.unwrap();
    }

    fn tls_fixtures() -> (tokio_rustls::TlsAcceptor, loach_common::tls::ClientTls) {
        let directory = tempfile::tempdir().unwrap();
        let cert = directory.path().join("server.crt");
        let key = directory.path().join("server.key");
        std::fs::write(&cert, include_str!("../../testdata/tls/server.crt")).unwrap();
        std::fs::write(&key, include_str!("../../testdata/tls/server.key")).unwrap();
        let acceptor =
            tokio_rustls::TlsAcceptor::from(loach_common::tls::server_config(&cert, &key).unwrap());
        let client = loach_common::tls::ClientTls::load(&cert, "loach").unwrap();
        (acceptor, client)
    }

    #[tokio::test]
    async fn probes_server_capabilities_over_tls() {
        let (acceptor, client_tls) = tls_fixtures();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = acceptor.accept(socket).await.unwrap();
            let mut preface = [0u8; MUX_PREFACE_LENGTH];
            socket.read_exact(&mut preface).await.unwrap();
            socket
                .write_all(&encode_server_preface(MuxCapabilities::none().with_ipv6()))
                .await
                .unwrap();
            socket.flush().await.unwrap();
        });

        let capabilities = probe_capabilities(&[server_addr], Some(&client_tls))
            .await
            .unwrap();
        assert!(capabilities.ipv6());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn probes_server_capabilities() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut preface = [0u8; MUX_PREFACE_LENGTH];
            socket.read_exact(&mut preface).await.unwrap();
            send_server_preface(&mut socket).await;
        });

        let capabilities = probe_capabilities(&[server_addr], None).await.unwrap();
        assert!(capabilities.ipv6());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn pool_reuses_one_connection_for_multiple_streams() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let streams = Arc::new(AtomicUsize::new(0));
        let server_connections = Arc::clone(&connections);
        let server_streams = Arc::clone(&streams);

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            server_connections.fetch_add(1, Ordering::Relaxed);

            let mut preface = [0u8; MUX_PREFACE_LENGTH];
            socket.read_exact(&mut preface).await.unwrap();
            assert_eq!(decode_preface(&preface).unwrap(), PROTOCOL_VERSION);
            send_server_preface(&mut socket).await;

            let mut mux = MuxServer::new(TokioAsyncReadCompatExt::compat(socket), 8);
            while let Some(stream) = mux.next_stream().await {
                server_streams.fetch_add(1, Ordering::Relaxed);
                let stream = FuturesAsyncReadCompatExt::compat(stream.unwrap());
                tokio::spawn(async move {
                    let mut framed = Framed::new(stream, TunnelCodec::new());
                    while let Some(frame) = framed.next().await {
                        match frame.unwrap() {
                            Message::Handshake(_) => {}
                            Message::Data(payload) => {
                                framed.send(Message::Data(payload)).await.unwrap();
                            }
                            Message::Close => {
                                framed.send(Message::Close).await.unwrap();
                                break;
                            }
                        }
                    }
                });
            }
        });

        let pool = MuxPool::new(
            vec![server_addr],
            Authenticator::new("secret").unwrap(),
            MuxOptions::new(4, 8),
            None,
        );
        let target: TargetAddr = "example.com:80".parse().unwrap();
        let first = pool.connect(target.clone()).await.unwrap();
        let second = pool.connect(target).await.unwrap();

        let (first_local, mut first_app) = tokio::io::duplex(1024);
        let (second_local, mut second_app) = tokio::io::duplex(1024);
        let first_relay = tokio::spawn(first.relay(first_local));
        let second_relay = tokio::spawn(second.relay(second_local));

        for (app, payload) in [
            (&mut first_app, &b"alpha"[..]),
            (&mut second_app, &b"beta"[..]),
        ] {
            app.write_all(payload).await.unwrap();
            app.shutdown().await.unwrap();
            let mut echoed = Vec::new();
            app.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(&echoed, payload);
        }

        timeout(Duration::from_secs(5), first_relay)
            .await
            .expect("first relay timed out")
            .unwrap()
            .unwrap();
        timeout(Duration::from_secs(5), second_relay)
            .await
            .expect("second relay timed out")
            .unwrap()
            .unwrap();

        assert_eq!(connections.load(Ordering::Relaxed), 1);
        assert_eq!(streams.load(Ordering::Relaxed), 2);

        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn dialing_slot_is_released_after_successful_dial() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut preface = [0u8; MUX_PREFACE_LENGTH];
            socket.read_exact(&mut preface).await.unwrap();
            send_server_preface(&mut socket).await;
            let mut mux = MuxServer::new(TokioAsyncReadCompatExt::compat(socket), 8);
            while let Some(stream) = mux.next_stream().await {
                drop(stream);
            }
        });

        let pool = MuxPool::new(
            vec![server_addr],
            Authenticator::new("secret").unwrap(),
            MuxOptions::new(4, 8),
            None,
        );
        let tunnel = pool
            .connect("example.com:80".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(
            pool.state.lock().await.dialing,
            0,
            "dialing slot must be released after a successful dial"
        );
        drop(tunnel);

        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn pool_waits_until_a_stream_slot_is_released() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut preface = [0u8; MUX_PREFACE_LENGTH];
            socket.read_exact(&mut preface).await.unwrap();
            send_server_preface(&mut socket).await;

            let mut mux = MuxServer::new(TokioAsyncReadCompatExt::compat(socket), 8);
            while let Some(stream) = mux.next_stream().await {
                let stream = FuturesAsyncReadCompatExt::compat(stream.unwrap());
                tokio::spawn(async move {
                    let mut framed = Framed::new(stream, TunnelCodec::new());
                    // 持续读取但不应答，保持 stream 存活。
                    while framed.next().await.is_some() {}
                });
            }
        });

        let pool = Arc::new(MuxPool::new(
            vec![server_addr],
            Authenticator::new("secret").unwrap(),
            MuxOptions::new(1, 1),
            None,
        ));
        let target: TargetAddr = "example.com:80".parse().unwrap();
        let first = pool.connect(target.clone()).await.unwrap();

        let second_pool = Arc::clone(&pool);
        let mut second = tokio::spawn(async move { second_pool.connect(target).await });
        assert!(
            timeout(Duration::from_millis(200), &mut second)
                .await
                .is_err(),
            "second stream should wait for a free slot"
        );

        drop(first);
        let second = timeout(Duration::from_secs(2), second)
            .await
            .expect("second stream should start after the slot is released")
            .unwrap();
        drop(second);

        server.abort();
        let _ = server.await;
    }
}
