//! 命中 `exclude_domains` 时，从物理网卡直接连接目标。
//!
//! TUN 路由默认把 `0.0.0.0/0` 指向虚拟网卡，普通 `TcpStream::connect` 会
//! 再次进入 TUN。这里在 Linux 上使用 `SO_BINDTODEVICE` 把直连 socket 绑定到
//! 物理网卡；其他平台用服务器地址对应的物理源地址绑定的方式尽力而为。

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use anyhow::{Context, Result};
use futures_util::FutureExt;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpSocket, TcpStream},
    time::timeout,
};
use tokio_util::sync::CancellationToken;

/// 直连目标的连接超时。
const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// 双向转发的单次读写大小。
const RELAY_BUFFER_SIZE: usize = 64 * 1024;

/// 启动时采集到的物理网卡名称（仅 Linux 可用于 `SO_BINDTODEVICE`）。
#[derive(Debug, Clone, Default)]
pub(super) struct DirectDevices {
    pub(super) v4: Option<String>,
    pub(super) v6: Option<String>,
}

/// 物理网卡直连器。
pub(super) struct DirectConnector {
    v4: Option<PhysicalRoute>,
    v6: Option<PhysicalRoute>,
    timeout: Duration,
}

struct PhysicalRoute {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    device: Option<String>,
    source: Option<IpAddr>,
}

impl DirectConnector {
    /// 使用启动时采集的物理网卡与服务端地址构造直连器。
    pub(super) fn new(devices: &DirectDevices, server_addrs: &[SocketAddr]) -> Self {
        let v4 = physical_route(devices.v4.clone(), source_address(server_addrs, false));
        let v6 = physical_route(devices.v6.clone(), source_address(server_addrs, true));
        Self {
            v4,
            v6,
            timeout: DIRECT_CONNECT_TIMEOUT,
        }
    }

    /// 是否至少有一个地址族具备直连能力。
    pub(super) fn is_available(&self) -> bool {
        self.v4.is_some() || self.v6.is_some()
    }

    /// 从物理网卡连接目标。
    pub(super) async fn connect(&self, target: SocketAddr) -> Result<TcpStream> {
        let route = match target {
            SocketAddr::V4(_) => self.v4.as_ref(),
            SocketAddr::V6(_) => self.v6.as_ref(),
        }
        .context("no physical route available for this address family")?;

        let socket = match target {
            SocketAddr::V4(_) => TcpSocket::new_v4(),
            SocketAddr::V6(_) => TcpSocket::new_v6(),
        }
        .context("failed to create direct socket")?;

        #[cfg(target_os = "linux")]
        {
            let device = route
                .device
                .as_deref()
                .context("no physical device for direct connection")?;
            socket
                .bind_device(Some(device.as_bytes()))
                .with_context(|| format!("failed to bind direct socket to `{device}`"))?;
        }

        let bind_ip = route.source.unwrap_or(match target {
            SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        });
        socket
            .bind(SocketAddr::new(bind_ip, 0))
            .context("failed to bind direct socket")?;

        let stream = timeout(self.timeout, socket.connect(target))
            .await
            .with_context(|| format!("timed out connecting directly to {target}"))?
            .with_context(|| format!("failed to connect directly to {target}"))?;
        stream
            .set_nodelay(true)
            .context("failed to set TCP_NODELAY on direct socket")?;
        Ok(stream)
    }
}

/// 在本地流与直连目标之间双向转发。
///
/// 与 `copy_bidirectional` 不同：本地流是 netstack 的 `TcpStream`，它的
/// `poll_shutdown` 要等整条连接进入 Closed 才返回 Ready。这里只在收到目标
/// EOF 时驱动一次 shutdown 以发出 FIN，不等待它完成。
pub(super) async fn relay<L, U>(local: L, upstream: U) -> Result<()>
where
    L: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (mut local_read, mut local_write) = tokio::io::split(local);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);
    let cancel = CancellationToken::new();
    let reader_cancel = cancel.clone();
    let writer_cancel = cancel.clone();

    let local_to_upstream = async {
        let mut buffer = vec![0u8; RELAY_BUFFER_SIZE];
        loop {
            let read = tokio::select! {
                _ = reader_cancel.cancelled() => break,
                read = local_read.read(&mut buffer) => read,
            };
            match read {
                Ok(0) => break,
                Ok(read) => {
                    if let Err(error) = upstream_write.write_all(&buffer[..read]).await {
                        cancel.cancel();
                        return Err(error).context("failed to write to direct target");
                    }
                }
                Err(error) => {
                    cancel.cancel();
                    return Err(error).context("failed to read from local stream");
                }
            }
        }
        let _ = upstream_write.shutdown().await;
        Ok(())
    };

    let upstream_to_local = async {
        let mut buffer = vec![0u8; RELAY_BUFFER_SIZE];
        loop {
            let read = tokio::select! {
                _ = writer_cancel.cancelled() => break,
                read = upstream_read.read(&mut buffer) => read,
            };
            match read {
                Ok(0) => break,
                Ok(read) => {
                    if let Err(error) = local_write.write_all(&buffer[..read]).await {
                        cancel.cancel();
                        return Err(error).context("failed to write to local stream");
                    }
                }
                Err(error) => {
                    cancel.cancel();
                    return Err(error).context("failed to read from direct target");
                }
            }
        }
        let _ = local_write.shutdown().now_or_never();
        Ok(())
    };

    let (local_result, upstream_result) = tokio::join!(local_to_upstream, upstream_to_local);
    local_result?;
    upstream_result?;
    Ok(())
}

fn physical_route(device: Option<String>, source: Option<IpAddr>) -> Option<PhysicalRoute> {
    #[cfg(target_os = "linux")]
    {
        // Linux 上只绑定源地址无法可靠地绕过 TUN 的 /1 路由，必须有设备名。
        device.as_ref()?;
    }
    #[cfg(not(target_os = "linux"))]
    {
        // 其他平台没有 SO_BINDTODEVICE，只能依赖绑定的物理源地址。
        source?;
    }
    Some(PhysicalRoute { device, source })
}

/// 查询连接服务端时使用的物理源地址（只做路由查询，不发包）。
fn source_address(server_addrs: &[SocketAddr], ipv6: bool) -> Option<IpAddr> {
    let target = server_addrs.iter().find(|addr| addr.is_ipv6() == ipv6)?;
    let bind = if ipv6 {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    };
    let socket = std::net::UdpSocket::bind(bind).ok()?;
    socket.connect(target).ok()?;
    let address = socket.local_addr().ok()?.ip();
    (!address.is_unspecified()).then_some(address)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_a_device_on_linux() {
        let devices = DirectDevices::default();
        let connector = DirectConnector::new(&devices, &[]);
        assert!(!connector.is_available());
    }

    #[test]
    fn uses_server_route_as_physical_source() {
        let source = source_address(&["127.0.0.1:1".parse().unwrap()], false);
        assert_eq!(source, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert_eq!(source_address(&[], false), None);
    }

    #[tokio::test]
    async fn connects_from_the_physical_device() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });

        let devices = DirectDevices {
            v4: Some("lo".to_owned()),
            v6: None,
        };
        let connector = DirectConnector::new(&devices, &["127.0.0.1:1".parse().unwrap()]);
        let mut stream = connector.connect(address).await.unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut stream, b"ping")
            .await
            .unwrap();

        let (mut accepted, _) = accept.await.unwrap();
        let mut buffer = [0u8; 4];
        tokio::io::AsyncReadExt::read_exact(&mut accepted, &mut buffer)
            .await
            .unwrap();
        assert_eq!(&buffer, b"ping");
    }
}
