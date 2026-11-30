//! Loach 服务端入口：监听端口、处理会话并支持优雅停机。

use std::{
    env,
    future::Future,
    net::SocketAddr,
    path::PathBuf,
    process,
    sync::{Arc, Once},
    time::Duration,
};

use anyhow::{Context, Result};
use futures_util::StreamExt;
use loach_common::{
    cli::{CliError, ColorChoice, Options},
    codec::TunnelCodec,
    crypto::Authenticator,
    protocol::{Handshake, MAX_FRAME_LENGTH, MAX_HANDSHAKE_FRAME_LENGTH, Message, TargetAddr},
};
use loach_server::{config::ServerConfig, dns, icmp, relay, session};
use tokio::{
    io::AsyncRead,
    net::{TcpListener, TcpStream},
    signal,
    task::JoinSet,
    time::timeout,
};
use tokio_util::codec::Framed;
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
    let dns_upstream = config.dns.upstream_addr()?;
    debug!(?dns_upstream, "服务端 DNS 上游解析器");

    serve(
        listener,
        authenticator,
        Duration::from_secs(config.timeout.connect_secs),
        Duration::from_secs(config.timeout.idle_secs),
        config.server.max_sessions,
        dns_upstream,
        shutdown_signal(),
    )
    .await
}

/// 接受连接并处理会话，直到 `shutdown` 完成。
///
/// 并发会话数达到 `max_sessions` 时暂停 `accept`，等已有会话释放槽位后
/// 再继续。每个会话占用「隧道连接 + 目标连接」两个文件描述符，限制并发
/// 可以把 fd 用量控制在进程限制以内，避免 `accept` 报 `Too many open files`。
async fn serve<S>(
    listener: TcpListener,
    authenticator: Arc<Authenticator>,
    connect_timeout: Duration,
    idle_timeout: Duration,
    max_sessions: usize,
    dns_upstream: Option<SocketAddr>,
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

    info!(listen = %local_addr, max_sessions, "开始监听连接");
    'accept: loop {
        // 达到并发上限时不再 accept，形成背压。
        if sessions.len() >= max_sessions {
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
                        debug!(%peer, "接受新的隧道连接");
                        let authenticator = Arc::clone(&authenticator);
                        sessions.spawn(async move {
                            if let Err(error) = handle_connection(
                                socket,
                                peer,
                                authenticator,
                                connect_timeout,
                                idle_timeout,
                                dns_upstream,
                            )
                            .await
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

async fn handle_connection(
    socket: TcpStream,
    peer: SocketAddr,
    authenticator: Arc<Authenticator>,
    connect_timeout: Duration,
    idle_timeout: Duration,
    dns_upstream: Option<SocketAddr>,
) -> Result<()> {
    socket
        .set_nodelay(true)
        .context("failed to set TCP_NODELAY")?;

    let mut framed = Framed::new(
        socket,
        TunnelCodec::with_max_frame_length(MAX_HANDSHAKE_FRAME_LENGTH),
    );
    let Some(handshake) = read_handshake(&mut framed, peer, connect_timeout).await? else {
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
            session::authenticate(&handshake, &authenticator)
                .with_context(|| format!("failed to establish session for {peer}"))?;
            debug!(%peer, %target, "ICMP 会话已建立");
            return icmp::handle(framed, *target, connect_timeout)
                .await
                .with_context(|| format!("icmp session failed for {peer}"));
        }
        TargetAddr::Dns => {
            session::authenticate(&handshake, &authenticator)
                .with_context(|| format!("failed to establish session for {peer}"))?;
            debug!(%peer, "DNS 会话已建立");
            return dns::handle(framed, dns_upstream, connect_timeout)
                .await
                .with_context(|| format!("dns session failed for {peer}"));
        }
        _ => {}
    }

    debug!(%peer, target = %handshake.target, "正在连接目标主机");
    let upstream = session::open_upstream(&handshake, &authenticator, connect_timeout)
        .await
        .with_context(|| format!("failed to establish session for {peer}"))?;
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
    info!(%peer, target = %handshake.target, "会话已建立");

    debug!(%peer, target = %handshake.target, "开始双向转发");
    let stats = match relay::relay(framed, upstream, idle_timeout).await {
        Ok(stats) => stats,
        Err(error) if loach_common::error::is_connection_closed(error.chain()) => {
            // 客户端取消请求、目标主机提前关闭等都属正常结束，不算会话异常。
            let error = loach_common::error::format_chain(error.chain());
            debug!(%peer, target = %handshake.target, %error, "会话因对端断开而结束");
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
        "会话已关闭"
    );
    Ok(())
}

fn init_tracing(color: ColorChoice) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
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
    use super::*;
    use bytes::{Bytes, BytesMut};
    use futures_util::SinkExt;
    use loach_common::protocol::{Handshake, TargetAddr};

    async fn open_tunnel(
        server_addr: SocketAddr,
        target: TargetAddr,
        authenticator: &Authenticator,
    ) -> Framed<TcpStream, TunnelCodec> {
        let stream = TcpStream::connect(server_addr).await.unwrap();
        let mut framed = Framed::new(stream, TunnelCodec::new());

        let mut signed = BytesMut::new();
        target.encode(&mut signed).unwrap();
        let token = authenticator.sign(&signed);
        framed
            .send(Message::Handshake(Handshake::new(
                target,
                Bytes::copy_from_slice(&token),
            )))
            .await
            .unwrap();
        framed
    }

    #[tokio::test]
    async fn pauses_accepting_when_session_limit_is_reached() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let authenticator = Arc::new(Authenticator::new("secret").unwrap());

        let server = tokio::spawn(serve(
            listener,
            Arc::clone(&authenticator),
            Duration::from_secs(2),
            Duration::from_secs(2),
            1,
            None,
            std::future::pending::<()>(),
        ));

        let target = TargetAddr::from(upstream_addr);
        let first = open_tunnel(server_addr, target.clone(), &authenticator).await;
        let (first_upstream, _) = timeout(Duration::from_secs(2), upstream.accept())
            .await
            .expect("first session should connect to the upstream")
            .unwrap();

        // 上限已满：第二条隧道不应被处理，也不应该连接上游。
        let second = open_tunnel(server_addr, target, &authenticator).await;
        assert!(
            timeout(Duration::from_millis(200), upstream.accept())
                .await
                .is_err(),
            "server accepted more sessions than max_sessions allows"
        );

        // 结束第一条会话后，服务端应继续处理排队的连接。
        drop(first);
        drop(first_upstream);
        let (_second_upstream, _) = timeout(Duration::from_secs(2), upstream.accept())
            .await
            .expect("queued session should be accepted once a slot frees")
            .unwrap();

        drop(second);
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn rejects_non_tunnel_first_frame() {
        use tokio::io::AsyncWriteExt;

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
        let mut signed = BytesMut::new();
        target.encode(&mut signed).unwrap();
        let token = authenticator.sign(&signed);
        client
            .send(Message::Handshake(Handshake::new(
                target.clone(),
                Bytes::copy_from_slice(&token),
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
    async fn keeps_serving_after_non_tunnel_connection() {
        use std::io::ErrorKind;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let authenticator = Arc::new(Authenticator::new("secret").unwrap());

        let server = tokio::spawn(serve(
            listener,
            Arc::clone(&authenticator),
            Duration::from_secs(2),
            Duration::from_secs(2),
            4,
            None,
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

        // 之后的正常客户端仍能建立会话并连接目标主机。
        let target = TargetAddr::from(upstream_addr);
        let tunnel = open_tunnel(server_addr, target, &authenticator).await;
        let (_upstream, _) = timeout(Duration::from_secs(2), upstream.accept())
            .await
            .expect("server should still accept tunnel sessions")
            .unwrap();

        drop(tunnel);
        server.abort();
        let _ = server.await;
    }
}
