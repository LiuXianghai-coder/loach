//! Loach 服务端入口：监听端口、处理会话并支持优雅停机。

use std::{
    env,
    future::Future,
    io::ErrorKind,
    net::SocketAddr,
    path::{Path, PathBuf},
    process,
    sync::{Arc, Once},
    time::Duration,
};

use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use loach_common::{
    cli::{CliError, ColorChoice, Options},
    codec::TunnelCodec,
    crypto::Authenticator,
    mux::{
        MUX_PREFACE_LENGTH, MuxCapabilities, MuxServer, PrefaceError, TunnelIo, decode_preface,
        encode_server_preface,
    },
    protocol::{
        Handshake, MAX_FRAME_LENGTH, MAX_HANDSHAKE_FRAME_LENGTH, Message, PROTOCOL_VERSION,
        TargetAddr,
    },
};
use loach_server::{config::ServerConfig, dns, icmp, relay, session, udp};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    signal,
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::{
    codec::Framed,
    compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt},
};
use tracing::{debug, info, warn};
use tracing_subscriber::fmt::time::ChronoLocal;

const DEFAULT_CONFIG_PATH: &str = "config/server.toml";
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
/// `accept` 失败后的退避时间，避免在资源耗尽时忙循环刷日志。
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);
const USAGE: &str = "\
用法: loach-server [选项] [配置文件]

选项:
  --color=<when>  日志颜色输出: auto（默认，终端下着色）、always、never
      --no-color  等价于 --color=never
  -h, --help      显示本帮助
";

#[tokio::main]
async fn main() -> Result<()> {
    let options = match Options::parse_from(env::args_os()) {
        Ok(options) => options,
        Err(CliError::Help) => {
            print!("{USAGE}");
            return Ok(());
        }
        Err(error) => {
            eprintln!("错误: {error}\n\n{USAGE}");
            process::exit(2);
        }
    };
    init_tracing(options.color);

    let path = options
        .config_path
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH));
    let config = ServerConfig::load(&path)?;
    info!(
        config = %path.display(),
        listen = %config.server.listen,
        "服务端配置加载完成"
    );

    run(config).await
}

async fn run(config: ServerConfig) -> Result<()> {
    let listener = TcpListener::bind(&config.server.listen)
        .await
        .with_context(|| format!("failed to listen on `{}`", config.server.listen))?;
    let authenticator = Arc::new(
        Authenticator::new(config.server.token.as_bytes()).context("invalid server token")?,
    );
    let ipv6 = detect_ipv6_egress().await;
    let dns_upstream = config.dns.upstream_addrs(ipv6)?;
    if dns_upstream.is_empty() {
        warn!(
            "没有可用的 DNS 上游解析器（请设置 [dns] upstream 或检查系统 /etc/resolv.conf）；\
             客户端 dns.mode = \"server\" 的解析请求将失败"
        );
    } else {
        info!(?dns_upstream, "服务端 DNS 上游解析器");
    }

    info!(ipv6, "服务端出站能力检测完成");
    if let Err(error) = icmp::check_available() {
        warn!(
            %error,
            "ICMP 转发不可用，经隧道的 ping 会一直超时；请以 root 运行服务端，或把运行用户/组加入 net.ipv4.ping_group_range"
        );
    }
    let capabilities = if ipv6 {
        MuxCapabilities::none().with_ipv6()
    } else {
        MuxCapabilities::none()
    };
    let tls = server_tls(&config)?;

    let monitor_enabled = config.plugins.monitor.enabled;
    if monitor_enabled {
        loach_plugin::monitor::server::mark_started();
        info!("Monitor 插件已启用");
    }
    let context = SessionContext {
        authenticator,
        connect_timeout: Duration::from_secs(config.timeout.connect_secs),
        idle_timeout: Duration::from_secs(config.timeout.idle_secs),
        dns_upstream,
        limiter: Arc::new(Semaphore::new(config.server.max_sessions)),
        max_streams: config.server.max_streams,
        capabilities,
        replay: Arc::new(session::ReplayGuard::new(
            Duration::from_secs(config.server.handshake_window_secs),
            config.server.replay_cache_max_entries,
        )),
        tls,
        monitor_enabled,
    };
    serve(
        listener,
        context,
        config.server.max_connections,
        shutdown_signal(),
    )
    .await
}

/// 检测服务端是否具备 IPv6 出口。
///
/// 只做路由查询（UDP connect 不会发送数据），启动开销很小；如果内核没有
/// IPv6 地址或默认路由，会返回 `ENETUNREACH`。
/// 根据配置构建 TLS acceptor；未启用时返回 `None`。
fn server_tls(config: &ServerConfig) -> Result<Option<TlsAcceptor>> {
    if !config.tls.enabled {
        return Ok(None);
    }
    let cert = config
        .tls
        .cert
        .as_deref()
        .context("tls.cert is required when tls.enabled = true")?;
    let key = config
        .tls
        .key
        .as_deref()
        .context("tls.key is required when tls.enabled = true")?;
    let tls = loach_common::tls::server_config(Path::new(cert), Path::new(key))
        .context("failed to initialize TLS")?;
    info!(cert = %cert, "TLS 传输加密已启用");
    Ok(Some(TlsAcceptor::from(tls)))
}

async fn detect_ipv6_egress() -> bool {
    const PROBE: &str = "[2001:4860:4860::8888]:53";
    let Ok(socket) = tokio::net::UdpSocket::bind("[::]:0").await else {
        return false;
    };
    let Ok(target) = PROBE.parse::<SocketAddr>() else {
        return false;
    };
    socket.connect(target).await.is_ok()
}

/// 所有 mux 连接共享的会话配置。
#[derive(Clone)]
struct SessionContext {
    authenticator: Arc<Authenticator>,
    connect_timeout: Duration,
    idle_timeout: Duration,
    dns_upstream: Vec<SocketAddr>,
    /// 全局上游会话上限；每条 stream 连接目标前获取一个槽位。
    limiter: Arc<Semaphore>,
    /// 每条 mux 连接允许的最大 stream 数。
    max_streams: usize,
    /// 在 mux 前言中返回给客户端的服务端能力。
    capabilities: MuxCapabilities,
    /// 所有 stream 共享的握手重放缓存。
    replay: Arc<session::ReplayGuard>,
    /// TLS 传输加密；`None` 表示明文传输。
    tls: Option<TlsAcceptor>,
    /// 是否启用 Monitor 插件处理 `TargetAddr::Monitor` 会话。
    monitor_enabled: bool,
}

impl SessionContext {
    /// 校验一条会话 stream 的握手。
    fn authenticate(&self, handshake: &Handshake) -> Result<()> {
        session::authenticate(handshake, &self.authenticator, &self.replay)
    }
}

/// 接受 mux 连接并处理其中的 stream，直到 `shutdown` 完成。
///
/// 同时存在的隧道 TCP 连接数达到 `max_connections` 时暂停 `accept`，
/// 等已有连接结束后再继续。上游会话由全局信号量 `limiter` 限制：超出时
/// 只拒绝新 stream，不会阻塞其他客户端。
async fn serve<S>(
    listener: TcpListener,
    context: SessionContext,
    max_connections: usize,
    shutdown: S,
) -> Result<()>
where
    S: Future<Output = ()>,
{
    let local_addr = listener
        .local_addr()
        .context("failed to read listen address")?;
    tokio::pin!(shutdown);
    let mut sessions = JoinSet::new();

    info!(
        listen = %local_addr,
        max_connections,
        max_streams = context.max_streams,
        max_sessions = context.limiter.available_permits(),
        "开始监听连接"
    );
    'accept: loop {
        // 达到连接上限时不再 accept，形成背压。
        if sessions.len() >= max_connections {
            tokio::select! {
                _ = &mut shutdown => {
                    info!("收到停机信号");
                    break 'accept;
                }
                joined = sessions.join_next() => {
                    if let Some(Err(error)) = joined {
                        warn!(%error, "会话任务异常退出");
                    }
                }
            }
            continue;
        }

        tokio::select! {
            _ = &mut shutdown => {
                info!("收到停机信号");
                break 'accept;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((socket, peer)) => {
                        debug!(%peer, "接受新的 mux 连接");
                        let context = context.clone();
                        sessions.spawn(async move {
                            if let Err(error) =
                                handle_connection(socket, peer, context).await
                            {
                                let error = loach_common::error::format_chain(error.chain());
                                warn!(%peer, %error, "会话异常结束");
                            }
                        });
                    }
                    Err(error) => {
                        // accept 失败不会新增文件描述符；退避一小段时间，
                        // 避免 fd 耗尽时忙循环空耗 CPU 并刷爆日志。
                        warn!(%error, "接受连接失败，稍后重试");
                        tokio::select! {
                            _ = &mut shutdown => {
                                info!("收到停机信号");
                                break 'accept;
                            }
                            _ = tokio::time::sleep(ACCEPT_RETRY_DELAY) => {}
                        }
                    }
                }
            }
            joined = sessions.join_next(), if !sessions.is_empty() => {
                if let Some(Err(error)) = joined {
                    warn!(%error, "会话任务异常退出");
                }
            }
        }
    }

    // 停止接收新连接，给正在运行的会话一点时间自然结束。
    let _ = timeout(SHUTDOWN_GRACE, async {
        while sessions.join_next().await.is_some() {}
    })
    .await;
    sessions.shutdown().await;
    info!("服务端已停止");
    Ok(())
}

/// 读取并解析首个帧，要求它必须是握手帧。
///
/// 返回 `Ok(None)` 表示对端发来的不是 Loach 隧道协议（端口扫描、
/// HTTP/TLS 误连、客户端地址/端口配置错误等）：这类连接在建立会话之前
/// 就结束了，不属于会话异常，调用方直接关闭即可。
async fn read_handshake<T>(
    framed: &mut Framed<T, TunnelCodec>,
    peer: SocketAddr,
    connect_timeout: Duration,
) -> Result<Option<Handshake>>
where
    T: AsyncRead + Unpin,
{
    debug!(%peer, "等待握手帧");
    let first = match timeout(connect_timeout, framed.next()).await {
        Ok(Some(Ok(message))) => message,
        Ok(Some(Err(error))) => {
            let error = anyhow::Error::new(error);
            if loach_common::error::is_non_tunnel_traffic(error.chain()) {
                log_non_tunnel(peer, &loach_common::error::format_chain(error.chain()));
                return Ok(None);
            }
            return Err(error).context("failed to decode handshake");
        }
        Ok(None) => {
            debug!(%peer, "连接在握手前关闭");
            return Ok(None);
        }
        Err(_) => {
            debug!(
                %peer,
                timeout_secs = connect_timeout.as_secs(),
                "等待握手超时，关闭连接"
            );
            return Ok(None);
        }
    };

    match first {
        Message::Handshake(handshake) => Ok(Some(handshake)),
        Message::Data(_) => {
            log_non_tunnel(peer, "首帧是数据帧而不是握手帧");
            Ok(None)
        }
        Message::Close => {
            log_non_tunnel(peer, "首帧是关闭帧而不是握手帧");
            Ok(None)
        }
    }
}

/// 记录一次非隧道协议连接。
///
/// 公网端口被扫描时这类连接可能非常多，因此只在进程内第一次出现时用
/// `warn` 提示，之后降级为 `debug`，避免刷屏。
fn log_non_tunnel(peer: SocketAddr, reason: &str) {
    static WARNED: Once = Once::new();
    let mut first = false;
    WARNED.call_once(|| first = true);
    if first {
        warn!(
            %peer,
            %reason,
            "检测到非 Loach 隧道流量，连接已关闭（常见原因：公网端口被扫描、客户端地址/端口配置错误、或对端使用了 HTTP/TLS 协议）；后续同类连接只输出 debug 日志"
        );
    } else {
        debug!(%peer, %reason, "非隧道流量，连接已关闭");
    }
}

/// 读取并校验多路复用前言。
///
/// 返回 `Ok(false)` 表示这条 TCP 连接不是当前版本的 Loach 客户端（端口
/// 扫描、HTTP/TLS 误连、旧版客户端），调用方直接关闭即可。
async fn read_preface<T>(
    socket: &mut T,
    peer: SocketAddr,
    connect_timeout: Duration,
) -> Result<bool>
where
    T: AsyncRead + Unpin,
{
    let mut preface = [0u8; MUX_PREFACE_LENGTH];
    match timeout(connect_timeout, socket.read_exact(&mut preface)).await {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => {
            if is_disconnect(&error) {
                debug!(%peer, "连接在前言阶段关闭");
                return Ok(false);
            }
            return Err(error).context("failed to read mux preface");
        }
        Err(_) => {
            debug!(
                %peer,
                timeout_secs = connect_timeout.as_secs(),
                "等待 mux 前言超时，关闭连接"
            );
            return Ok(false);
        }
    }

    match decode_preface(&preface) {
        Ok(version) => {
            debug!(%peer, version, "收到 mux 前言");
            Ok(true)
        }
        Err(PrefaceError::UnsupportedVersion(version)) => {
            warn!(
                %peer,
                client_version = version,
                server_version = PROTOCOL_VERSION,
                "客户端协议版本不匹配，连接已关闭（请同时升级客户端与服务端）"
            );
            Ok(false)
        }
        Err(PrefaceError::InvalidMagic) => {
            log_non_tunnel(peer, &format!("首部不是 Loach mux 前言: {preface:02x?}"));
            Ok(false)
        }
    }
}

fn is_disconnect(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::BrokenPipe
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::UnexpectedEof
            | ErrorKind::NotConnected
    )
}

async fn handle_connection(
    socket: TcpStream,
    peer: SocketAddr,
    context: SessionContext,
) -> Result<()> {
    loach_common::mux::configure_tcp_stream(&socket)
        .context("failed to configure tunnel socket")?;

    // TLS 握手先于 Loach 前言；未启用 TLS 时保持原有的明文传输。
    let mut socket: Box<dyn TunnelIo> = match &context.tls {
        Some(acceptor) => match timeout(context.connect_timeout, acceptor.accept(socket)).await {
            Ok(Ok(stream)) => Box::new(stream),
            Ok(Err(error)) => {
                debug!(%peer, %error, "TLS 握手失败，连接已关闭");
                return Ok(());
            }
            Err(_) => {
                debug!(
                    %peer,
                    timeout_secs = context.connect_timeout.as_secs(),
                    "等待 TLS 握手超时，关闭连接"
                );
                return Ok(());
            }
        },
        None => Box::new(socket),
    };

    if !read_preface(&mut socket, peer, context.connect_timeout).await? {
        return Ok(());
    }

    // 版本 3 起，服务端在客户端前言之后返回能力前言，供客户端决定是否
    // 代理 IPv6。必须紧跟在客户端前言之后、yamux 帧之前发送。
    let server_preface = encode_server_preface(context.capabilities);
    match timeout(context.connect_timeout, socket.write_all(&server_preface)).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            debug!(%peer, %error, "发送服务端 mux 前言失败");
            return Ok(());
        }
        Err(_) => {
            debug!(%peer, "发送服务端 mux 前言超时");
            return Ok(());
        }
    }

    let socket = TokioAsyncReadCompatExt::compat(socket);
    let mut mux = MuxServer::new(socket, context.max_streams);
    let mut streams = JoinSet::new();

    loop {
        tokio::select! {
            inbound = mux.next_stream() => {
                match inbound {
                    Some(Ok(stream)) => {
                        debug!(%peer, "接受 mux stream");
                        let stream = FuturesAsyncReadCompatExt::compat(stream);
                        let context = context.clone();
                        streams.spawn(async move {
                            if let Err(error) = handle_stream(stream, peer, context).await {
                                let closed =
                                    loach_common::error::is_connection_closed(error.chain());
                                let error = loach_common::error::format_chain(error.chain());
                                if closed {
                                    debug!(%peer, %error, "mux stream 因对端断开而结束");
                                } else {
                                    warn!(%peer, %error, "mux stream 异常结束");
                                }
                            }
                        });
                    }
                    Some(Err(error)) => {
                        // 对端直接断开（包括 TLS 客户端未发送 close_notify）属于
                        // 正常结束；只有真正的协议/IO 错误才按异常记录。
                        let error = anyhow::Error::new(error);
                        if loach_common::error::is_connection_closed(error.chain()) {
                            debug!(%peer, "mux 连接由对端关闭");
                        } else {
                            let error = loach_common::error::format_chain(error.chain());
                            debug!(%peer, %error, "mux 连接异常结束");
                        }
                        break;
                    }
                    None => {
                        debug!(%peer, "mux 连接已关闭");
                        break;
                    }
                }
            }
            joined = streams.join_next(), if !streams.is_empty() => {
                if let Some(Err(error)) = joined {
                    warn!(%error, "mux stream 任务异常退出");
                }
            }
        }
    }

    streams.shutdown().await;
    Ok(())
}

/// 处理 mux 连接上的一条会话 stream。
async fn handle_stream<T>(stream: T, peer: SocketAddr, context: SessionContext) -> Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let mut framed = Framed::new(
        stream,
        TunnelCodec::with_max_frame_length(MAX_HANDSHAKE_FRAME_LENGTH),
    );
    let Some(handshake) = read_handshake(&mut framed, peer, context.connect_timeout).await? else {
        return Ok(());
    };
    // 首帧确认是 Loach 握手后，放宽到数据帧的长度上限。
    framed.codec_mut().set_max_frame_length(MAX_FRAME_LENGTH);

    debug!(
        %peer,
        target = %handshake.target,
        token_len = handshake.token.len(),
        "收到握手帧"
    );

    // ICMP/DNS 不是字节流，单独走一次请求/响应，不进入 TCP 转发路径。
    match &handshake.target {
        TargetAddr::Icmp(target) => {
            context
                .authenticate(&handshake)
                .with_context(|| format!("failed to establish session for {peer}"))?;
            let Some(_permit) =
                acquire_session_slot(&context.limiter, context.connect_timeout, peer).await
            else {
                let _ = framed.send(Message::Close).await;
                return Ok(());
            };
            debug!(%peer, %target, "ICMP 会话已建立");
            return icmp::handle(framed, *target, context.connect_timeout)
                .await
                .with_context(|| format!("icmp session failed for {peer}"));
        }
        TargetAddr::Dns => {
            context
                .authenticate(&handshake)
                .with_context(|| format!("failed to establish session for {peer}"))?;
            let Some(_permit) =
                acquire_session_slot(&context.limiter, context.connect_timeout, peer).await
            else {
                let _ = framed.send(Message::Close).await;
                return Ok(());
            };
            debug!(%peer, "DNS 会话已建立");
            return dns::handle(framed, &context.dns_upstream, context.connect_timeout)
                .await
                .with_context(|| format!("dns session failed for {peer}"));
        }
        TargetAddr::Udp(target) => {
            context
                .authenticate(&handshake)
                .with_context(|| format!("failed to establish session for {peer}"))?;
            let Some(_permit) =
                acquire_session_slot(&context.limiter, context.connect_timeout, peer).await
            else {
                let _ = framed.send(Message::Close).await;
                return Ok(());
            };
            debug!(%peer, %target, "UDP 会话已建立");
            return udp::handle(framed, *target, context.idle_timeout)
                .await
                .with_context(|| format!("udp session failed for {peer}"));
        }
        TargetAddr::Monitor => {
            if !context.monitor_enabled {
                debug!(%peer, "Monitor 插件未启用，拒绝探测会话");
                let _ = framed.send(Message::Close).await;
                return Ok(());
            }
            context
                .authenticate(&handshake)
                .with_context(|| format!("failed to establish session for {peer}"))?;
            let Some(_permit) =
                acquire_session_slot(&context.limiter, context.connect_timeout, peer).await
            else {
                let _ = framed.send(Message::Close).await;
                return Ok(());
            };
            debug!(%peer, "Monitor 会话已建立");
            return loach_plugin::monitor::server::handle(framed)
                .await
                .with_context(|| format!("monitor session failed for {peer}"));
        }
        _ => {}
    }

    context
        .authenticate(&handshake)
        .with_context(|| format!("failed to establish session for {peer}"))?;
    let Some(_permit) = acquire_session_slot(&context.limiter, context.connect_timeout, peer).await
    else {
        let _ = framed.send(Message::Close).await;
        return Ok(());
    };

    debug!(%peer, target = %handshake.target, "正在连接目标主机");
    // 客户端握手后可能已经在发送数据；等待目标连接期间同时观察隧道，
    // 客户端取消（例如切换到直连）时立即放弃连接目标，避免继续占用
    // 文件描述符并误报连接超时。
    let connect = session::connect_target(&handshake.target, context.connect_timeout);
    tokio::pin!(connect);
    let mut prefetched: Option<Message> = None;
    let upstream = loop {
        tokio::select! {
            result = &mut connect => {
                break result
                    .with_context(|| format!("failed to establish session for {peer}"))?;
            }
            frame = framed.next(), if prefetched.is_none() => {
                match frame {
                    None => {
                        debug!(
                            %peer,
                            target = %handshake.target,
                            "客户端在目标连接完成前关闭了会话"
                        );
                        return Ok(());
                    }
                    Some(Ok(frame @ Message::Data(_))) | Some(Ok(frame @ Message::Close)) => {
                        // 缓存第一帧交给 relay；如果是 Close（半关闭），仍然
                        // 连接目标以便把目标响应转发回客户端。
                        prefetched = Some(frame);
                    }
                    Some(Ok(Message::Handshake(_))) => {
                        anyhow::bail!(
                            "unexpected handshake frame after session was established"
                        );
                    }
                    Some(Err(error)) => {
                        return Err(error).context("failed to decode tunnel frame");
                    }
                }
            }
        }
    };
    let upstream_local = upstream
        .local_addr()
        .map(|addr| addr.to_string())
        .unwrap_or_else(|_| "unknown".to_owned());
    debug!(
        %peer,
        target = %handshake.target,
        upstream_local = %upstream_local,
        "目标主机连接已建立"
    );
    debug!(%peer, target = %handshake.target, "会话已建立");

    debug!(%peer, target = %handshake.target, "开始双向转发");
    let started = std::time::Instant::now();
    let stats = match relay::relay_with_prefetch(framed, upstream, context.idle_timeout, prefetched)
        .await
    {
        Ok(stats) => stats,
        Err(error) if loach_common::error::is_connection_closed(error.chain()) => {
            // 客户端取消请求、目标主机提前关闭等都属正常结束，不算会话异常。
            let error = loach_common::error::format_chain(error.chain());
            debug!(
                %peer,
                target = %handshake.target,
                elapsed = ?started.elapsed(),
                %error,
                "会话因对端断开而结束"
            );
            return Ok(());
        }
        Err(error) => {
            return Err(error.context(format!("relay failed for {peer} -> {}", handshake.target)));
        }
    };
    debug!(
        %peer,
        sent = stats.client_to_upstream,
        received = stats.upstream_to_client,
        elapsed = ?started.elapsed(),
        "会话已关闭"
    );
    Ok(())
}

/// 获取一个全局上游会话槽位；超时或信号量关闭时返回 `None`。
async fn acquire_session_slot(
    limiter: &Arc<Semaphore>,
    connect_timeout: Duration,
    peer: SocketAddr,
) -> Option<OwnedSemaphorePermit> {
    match timeout(connect_timeout, Arc::clone(limiter).acquire_owned()).await {
        Ok(Ok(permit)) => Some(permit),
        Ok(Err(_)) => None,
        Err(_) => {
            static WARNED: Once = Once::new();
            let mut first = false;
            WARNED.call_once(|| first = true);
            if first {
                warn!(
                    %peer,
                    timeout_secs = connect_timeout.as_secs(),
                    "等待上游会话槽位超时，拒绝新会话；如频繁出现，请调大 server.max_sessions 并确认服务端 `ulimit -n` 足够大"
                );
            } else {
                debug!(
                    %peer,
                    timeout_secs = connect_timeout.as_secs(),
                    "等待上游会话槽位超时，拒绝新会话"
                );
            }
            None
        }
    }
}

fn init_tracing(color: ColorChoice) {
    let filter = match std::env::var("RUST_LOG") {
        Ok(value) if !value.trim().is_empty() => {
            let value = loach_common::cli::extend_rust_log_with_plugin(&value);
            tracing_subscriber::EnvFilter::try_new(value)
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"))
        }
        _ => tracing_subscriber::EnvFilter::new("info"),
    };
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_timer(ChronoLocal::rfc_3339())
        .with_ansi(color.ansi())
        .init();
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal as unix_signal};

        let mut terminate =
            unix_signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
        tokio::select! {
            _ = signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }

    #[cfg(not(unix))]
    {
        let _ = signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use futures_util::{SinkExt, StreamExt};
    use loach_common::{
        mux::{MuxClient, MuxStream},
        protocol::{Handshake, TargetAddr},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt};

    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    type TestStream = Framed<Compat<MuxStream>, TunnelCodec>;

    fn test_context(authenticator: Arc<Authenticator>, max_sessions: usize) -> SessionContext {
        SessionContext {
            authenticator,
            connect_timeout: Duration::from_secs(2),
            idle_timeout: Duration::from_secs(2),
            dns_upstream: Vec::new(),
            limiter: Arc::new(Semaphore::new(max_sessions)),
            max_streams: 8,
            capabilities: MuxCapabilities::none().with_ipv6(),
            replay: Arc::new(session::ReplayGuard::new(Duration::from_secs(60), 1024)),
            tls: None,
            monitor_enabled: false,
        }
    }

    const TEST_CERT: &str = include_str!("../../testdata/tls/server.crt");
    const TEST_KEY: &str = include_str!("../../testdata/tls/server.key");

    /// 写入测试证书并构造服务端 acceptor 与客户端固定信任配置。
    fn tls_fixtures() -> (TlsAcceptor, loach_common::tls::ClientTls) {
        let directory = tempfile::tempdir().unwrap();
        let cert = directory.path().join("server.crt");
        let key = directory.path().join("server.key");
        std::fs::write(&cert, TEST_CERT).unwrap();
        std::fs::write(&key, TEST_KEY).unwrap();
        let acceptor = TlsAcceptor::from(loach_common::tls::server_config(&cert, &key).unwrap());
        let client = loach_common::tls::ClientTls::load(&cert, "loach").unwrap();
        (acceptor, client)
    }

    async fn mux_client_tls(
        server_addr: SocketAddr,
        tls: &loach_common::tls::ClientTls,
    ) -> MuxClient {
        let socket = TcpStream::connect(server_addr).await.unwrap();
        loach_common::mux::configure_tcp_stream(&socket).unwrap();
        let connector = tokio_rustls::TlsConnector::from(tls.config());
        let socket = connector.connect(tls.server_name(), socket).await.unwrap();
        MuxClient::connect(socket, 8).await.unwrap()
    }

    /// 构造一个时间戳新鲜、nonce 唯一的已签名握手。
    fn test_handshake(target: TargetAddr, authenticator: &Authenticator) -> Handshake {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut nonce = [0u8; loach_common::protocol::NONCE_LENGTH];
        nonce[8..].copy_from_slice(&COUNTER.fetch_add(1, Ordering::Relaxed).to_be_bytes());
        let payload =
            loach_common::protocol::signing_payload(PROTOCOL_VERSION, timestamp, &nonce, &target)
                .unwrap();
        let token = authenticator.sign(&payload);
        Handshake::new(target, timestamp, nonce, Bytes::copy_from_slice(&token))
    }

    async fn mux_client(server_addr: SocketAddr) -> MuxClient {
        let socket = TcpStream::connect(server_addr).await.unwrap();
        MuxClient::connect(socket, 8).await.unwrap()
    }

    async fn open_stream(
        client: &MuxClient,
        target: TargetAddr,
        authenticator: &Authenticator,
    ) -> TestStream {
        let stream = client.open_stream().await.unwrap();
        let mut framed = Framed::new(
            FuturesAsyncReadCompatExt::compat(stream),
            TunnelCodec::new(),
        );

        framed
            .send(Message::Handshake(test_handshake(target, authenticator)))
            .await
            .unwrap();
        framed
    }

    async fn expect_data(stream: &mut TestStream) -> Bytes {
        match timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("timed out waiting for data frame")
            .expect("stream ended before data frame")
            .expect("failed to decode data frame")
        {
            Message::Data(payload) => payload,
            other => panic!("expected data frame, got {other:?}"),
        }
    }

    async fn expect_close(stream: &mut TestStream) {
        match timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("timed out waiting for close frame")
            .expect("stream ended before close frame")
            .expect("failed to decode close frame")
        {
            Message::Close => {}
            other => panic!("expected close frame, got {other:?}"),
        }
    }

    async fn echo_connections(listener: TcpListener, expected: usize) {
        for _ in 0..expected {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                loop {
                    let read = socket.read(&mut buffer).await.unwrap();
                    if read == 0 {
                        break;
                    }
                    socket.write_all(&buffer[..read]).await.unwrap();
                }
            });
        }
    }

    #[tokio::test]
    async fn serves_multiple_streams_over_one_mux_connection() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let echo = tokio::spawn(echo_connections(upstream, 2));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let authenticator = Arc::new(Authenticator::new("secret").unwrap());
        let server = tokio::spawn(serve(
            listener,
            test_context(Arc::clone(&authenticator), 8),
            4,
            std::future::pending::<()>(),
        ));

        let client = mux_client(server_addr).await;
        let target = TargetAddr::from(upstream_addr);
        let mut first = open_stream(&client, target.clone(), &authenticator).await;
        let mut second = open_stream(&client, target, &authenticator).await;

        first
            .send(Message::Data(Bytes::from_static(b"alpha")))
            .await
            .unwrap();
        second
            .send(Message::Data(Bytes::from_static(b"beta")))
            .await
            .unwrap();

        assert_eq!(&expect_data(&mut first).await[..], b"alpha");
        assert_eq!(&expect_data(&mut second).await[..], b"beta");

        first.send(Message::Close).await.unwrap();
        second.send(Message::Close).await.unwrap();
        expect_close(&mut first).await;
        expect_close(&mut second).await;

        echo.abort();
        drop(client);
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn pauses_accepting_when_connection_limit_is_reached() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let authenticator = Arc::new(Authenticator::new("secret").unwrap());
        let server = tokio::spawn(serve(
            listener,
            test_context(Arc::clone(&authenticator), 8),
            1,
            std::future::pending::<()>(),
        ));

        let target = TargetAddr::from(upstream_addr);
        let first_client = mux_client(server_addr).await;
        let first = open_stream(&first_client, target.clone(), &authenticator).await;
        let (first_upstream, _) = timeout(Duration::from_secs(2), upstream.accept())
            .await
            .expect("first stream should connect to the upstream")
            .unwrap();

        // 连接上限已满：第二条 mux 连接不会被处理，客户端也拿不到服务端前言。
        let mut second_client = tokio::spawn(mux_client(server_addr));
        assert!(
            timeout(Duration::from_millis(200), &mut second_client)
                .await
                .is_err(),
            "second mux connection should wait until a slot frees"
        );

        // 结束第一条连接后，服务端应继续处理排队的连接。
        drop(first);
        drop(first_client);
        drop(first_upstream);
        let second_client = timeout(Duration::from_secs(2), second_client)
            .await
            .expect("queued connection should be accepted once a slot frees")
            .unwrap();
        let second = open_stream(&second_client, target, &authenticator).await;
        let (_second_upstream, _) = timeout(Duration::from_secs(2), upstream.accept())
            .await
            .expect("queued connection should be accepted once a slot frees")
            .unwrap();

        drop(second);
        drop(second_client);
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn rejects_non_tunnel_first_frame() {
        let (mut client, server) = tokio::io::duplex(1024);
        let mut framed = Framed::new(
            server,
            TunnelCodec::with_max_frame_length(MAX_HANDSHAKE_FRAME_LENGTH),
        );
        client.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();

        let handshake = read_handshake(
            &mut framed,
            "127.0.0.1:1".parse().unwrap(),
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert!(handshake.is_none());
    }

    #[tokio::test]
    async fn reads_valid_handshake() {
        let (client, server) = tokio::io::duplex(1024);
        let mut client = Framed::new(client, TunnelCodec::new());
        let mut framed = Framed::new(
            server,
            TunnelCodec::with_max_frame_length(MAX_HANDSHAKE_FRAME_LENGTH),
        );

        let target: TargetAddr = "example.com:443".parse().unwrap();
        let authenticator = Authenticator::new("secret").unwrap();
        client
            .send(Message::Handshake(test_handshake(
                target.clone(),
                &authenticator,
            )))
            .await
            .unwrap();

        let handshake = read_handshake(
            &mut framed,
            "127.0.0.1:1".parse().unwrap(),
            Duration::from_secs(1),
        )
        .await
        .unwrap()
        .expect("valid handshake should be accepted");
        assert_eq!(handshake.target, target);
        assert!(session::verify_handshake(&handshake, &authenticator));
    }

    #[tokio::test]
    async fn keeps_serving_after_non_tunnel_or_old_protocol_connections() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let authenticator = Arc::new(Authenticator::new("secret").unwrap());
        let server = tokio::spawn(serve(
            listener,
            test_context(Arc::clone(&authenticator), 8),
            4,
            std::future::pending::<()>(),
        ));

        // 端口扫描/HTTP 探测：服务端应直接关闭连接，而不是计为会话异常。
        let mut probe = TcpStream::connect(server_addr).await.unwrap();
        probe.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut buffer = [0u8; 1];
        match timeout(Duration::from_secs(2), probe.read(&mut buffer))
            .await
            .expect("probe connection should be closed")
        {
            Ok(0) => {}
            Ok(read) => panic!("unexpected {read} bytes from closed probe connection"),
            Err(error) => assert_eq!(error.kind(), ErrorKind::ConnectionReset),
        }

        // 旧版客户端前言（版本 1）也应被拒绝，但服务端继续工作。
        let mut old = TcpStream::connect(server_addr).await.unwrap();
        let mut old_preface = loach_common::mux::encode_preface();
        old_preface[loach_common::mux::MUX_MAGIC.len()] = PROTOCOL_VERSION - 1;
        old.write_all(&old_preface).await.unwrap();
        let mut buffer = [0u8; 1];
        let _ = timeout(Duration::from_secs(2), old.read(&mut buffer)).await;

        // 之后的正常客户端仍能建立 stream 并连接目标主机。
        let target = TargetAddr::from(upstream_addr);
        let client = mux_client(server_addr).await;
        let tunnel = open_stream(&client, target, &authenticator).await;
        let (_upstream, _) = timeout(Duration::from_secs(2), upstream.accept())
            .await
            .expect("server should still accept mux sessions")
            .unwrap();

        drop(tunnel);
        drop(client);
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn serves_streams_over_tls() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let echo = tokio::spawn(echo_connections(upstream, 1));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let authenticator = Arc::new(Authenticator::new("secret").unwrap());
        let (acceptor, client_tls) = tls_fixtures();
        let mut context = test_context(Arc::clone(&authenticator), 8);
        context.tls = Some(acceptor);
        let server = tokio::spawn(serve(listener, context, 4, std::future::pending::<()>()));

        let client = mux_client_tls(server_addr, &client_tls).await;
        let target = TargetAddr::from(upstream_addr);
        let mut stream = open_stream(&client, target, &authenticator).await;

        stream
            .send(Message::Data(Bytes::from_static(b"tls")))
            .await
            .unwrap();
        assert_eq!(&expect_data(&mut stream).await[..], b"tls");

        stream.send(Message::Close).await.unwrap();
        expect_close(&mut stream).await;

        echo.abort();
        drop(client);
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn rejects_plaintext_client_when_tls_is_enabled() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let authenticator = Arc::new(Authenticator::new("secret").unwrap());
        let (acceptor, _client_tls) = tls_fixtures();
        let mut context = test_context(authenticator, 8);
        context.tls = Some(acceptor);
        let server = tokio::spawn(serve(listener, context, 4, std::future::pending::<()>()));

        // 明文客户端发送 Loach 前言后，TLS 服务端会拒绝握手；客户端不能
        // 建立 mux 连接（读取服务端前言失败或超时）。
        let socket = TcpStream::connect(server_addr).await.unwrap();
        let result = timeout(Duration::from_secs(6), MuxClient::connect(socket, 8)).await;
        assert!(
            !matches!(result, Ok(Ok(_))),
            "plaintext client must not establish a mux connection"
        );

        server.abort();
        let _ = server.await;
    }
}
