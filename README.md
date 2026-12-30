# 项目介绍
`Loach` 是一个基于 "TUN 虚拟网卡" 的代理网络请求的中转程序, 通过在客户端创建虚拟网卡的方式, 将所有请求流量路由到虚拟网卡发送给服务端, 服务端通过解析 IP/TCP/UDP 的头部信息, 得到需要发送的目的地址再发送实际的请求, 得到响应后再返回给客户端。所有代理会话通过 yamux 复用在少量长 TCP 连接上，避免为每条连接重新握手。

# 支持系统
Linux, MacOS, Windows

# 项目结构
```text
loach/
├── Cargo.toml                  # Workspace 根配置，统一管理依赖版本
├── config/
│   ├── client.toml             # Client 配置文件示例（Server地址、路由规则、密钥）
│   └── server.toml             # Server 配置文件示例（监听端口、超时时间、密钥）
├── common/                     # 共享核心库（协议定义、加解密、通用工具）
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs
│       ├── protocol.rs         # 自定义隧道协议帧（如: [目标IP类型 | 目标IP | 端口 | 数据长度 | Payload]）
│       ├── codec.rs            # 基于 tokio_util::codec 的粘包/拆包编解码器
│       ├── mux.rs              # yamux 多路复用：连接前言、连接驱动与 stream 打开
│       └── crypto.rs           # 隧道流量加密/鉴权模块（防探测与防篡改）
├── client/                     # 客户端二进制程序（运行在本地主机）
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs              # 客户端模块入口
│       ├── main.rs             # 入口、日志初始化、配置加载、启动流量拦截
│       ├── config.rs           # 客户端配置解析与校验
│       ├── mux.rs              # 客户端 mux 连接池（按活跃 stream 数选择连接）
│       ├── interceptor/        # 流量拦截层
│       │   ├── mod.rs
│       │   ├── route.rs        # Linux/Windows TUN 路由安装/清理（含服务端地址防回环）
│       │   ├── tun.rs          # (方案A) TUN 设备读写与用户态协议栈转换
│       │   ├── icmp.rs         # ICMP Echo 拦截与转发
│       │   ├── dns.rs          # DNS 查询拦截与服务端解析
│       │   ├── dns_cache.rs    # 服务端 DNS 结果缓存（TTL + 文件持久化）
│       │   ├── capture.rs      # tcpdump 风格抓包过滤与调试日志
│       │   ├── udp.rs          # 通用 UDP 会话表与数据报代理
│       │   ├── packet.rs       # IP/UDP 校验和等报文工具
│       │   └── tproxy.rs       # (方案B) Linux 透明代理与 SO_ORIGINAL_DST 提取
│       └── tunnel.rs           # 与 Server 建立连接、握手与隧道转发
├── plugin/                     # 可选插件框架与内置插件（Monitor 链路监测）
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs              # Plugin trait 与插件注册表
│       ├── config.rs           # [plugins.monitor] 配置解析与校验
│       └── monitor/            # Monitor 插件：RTT/抖动/丢包/上下行吞吐探测
└── server/                     # 服务端二进制程序（运行在远程代理服务器）
    ├── Cargo.toml
    └── src/
        ├── lib.rs              # 服务端模块入口
        ├── main.rs             # 入口、端口监听、优雅停机（Graceful Shutdown）
        ├── config.rs           # 服务端配置解析与校验
        ├── session.rs          # 校验握手，解析目标地址并发起真实 TCP 连接
        ├── icmp.rs             # 服务端 ICMP Echo 探测
        ├── dns.rs              # 服务端 DNS 解析（转发上游）
        ├── udp.rs              # 服务端 UDP 数据报转发
        └── relay.rs            # 双向全双工数据转发（隧道帧 <-> TCP 流）
```

# 技术栈
| 模块分类       | 推荐 Crate                               | 核心作用                                                     |
| -------------- | ---------------------------------------- | ------------------------------------------------------------ |
| 异步运行时     | tokio (features = ["full"])              | 提供异步 TCP/UDP 套接字、定时器、多线程调度器                |
| 流编解码器     | tokio-util (features = ["codec"])、bytes | 解决 TCP 粘包问题，自定义二进制帧协议（LengthDelimitedCodec） |
| 流量拦截 (L3)  | tun + smoltcp（或 netstack-lwip）        | tun 负责读写虚拟网卡 IP 包；smoltcp 将原始 IP 包转换为标准 TCP 流 |
| 流量拦截 (L4)  | socket2、nix                             | 在 Linux 下调用底层系统接口获取 SO_ORIGINAL_DST 原始目标地址 |
| 多路复用       | yamux                                    | 在少量长 TCP 连接上复用所有代理会话，减少握手、fd 与 TIME_WAIT |
| 传输加密       | rustls / tokio-rustls                    | 每条 mux 连接一条 TLS 会话；客户端固定信任服务端证书         |
| 配置与日志     | serde、toml、tracing、tracing-subscriber | 解析 TOML 配置文件，输出高性能结构化异步日志                 |
| 错误处理       | anyhow（应用层）、thiserror（库层）      | 简化异步任务中的错误传播与协议解析异常定义                   |

# 整体工作流程
1. 流量捕获（Client）：本机浏览器发起 HTTP 请求 -> 被 TUN 网卡或 iptables 拦截 -> Client 提取出真实目标地址（例如 93.184.216.34:80）。
2. 隧道封装（Client -> Server）：Client 与 Server 建立少量长连接，每条代理会话在连接上打开一条 yamux stream，先发送一个握手头帧（包含目标 IP、端口、时间戳、随机 nonce，以及覆盖这些字段的 HMAC 签名 Token），随后源源不断地转发应用层 TCP 载荷。
3. 代为请求（Server -> Target）：Server 校验 Token 并解析出目标地址 93.184.216.34:80，使用 TcpStream::connect 向真实目标服务器建立连接。
4. 双向透传（Full-Duplex Relay）：连接建立后，Server 调用 tokio::io::copy_bidirectional，将 Client 的请求发给目标服务器，同时将目标服务器的 HTTP 响应原路写回隧道，最终返回给本机浏览器

# 快速开始
```bash
# 编译整个 workspace
cargo build

# 运行全部单元测试
cargo test --workspace

# 启动服务端（默认读取 config/server.toml）
cargo run -p loach-server -- config/server.toml

# 启动客户端（显式指定配置文件；示例配置位于 config/client.toml）
cargo run -p loach-client -- config/client.toml

# 未指定配置文件时，默认查找当前目录下的 loach_client.toml
# 若当前目录下也不存在该文件，客户端会提示用户指定配置文件并退出
cargo run -p loach-client
```

> 客户端需要创建 TUN 虚拟网卡并修改系统路由，Linux 下请使用 root 运行
> （`cargo build -p loach-client` 后 `sudo ./target/debug/loach-client config/client.toml`），
> Windows 下请以管理员身份运行（需要能与 `loach-client.exe` 同目录的 `wintun.dll`）。
> Linux 与 Windows 都会自动安装并清理 `route.cidrs` 对应的路由；macOS 目前需要
> 手动配置路由（并确保服务端地址不经过 TUN，否则会形成流量回环）。
>
> Windows 下自动路由通过 PowerShell 的 `NetRoute` cmdlets 完成：路由写入
> `ActiveStore`（不会持久化到注册表），度量固定为 0 以优先于物理默认路由；
> 启动时会先清理 TUN 网卡上遗留的默认路由，退出时按「前缀 + 接口 + 下一跳」
> 删除本次添加的路由。因此客户端必须以管理员身份运行，否则添加路由会失败。
>
> Linux 下客户端安装的路由带有专用协议号（`proto 66`），启动时会先按协议号清理
> 上一次异常退出（例如 `kill -9`、崩溃）残留的路由，再以幂等方式安装本次需要的
> 路由：已存在且目标一致的路由直接复用，目标不一致时使用 `replace` 覆盖。因此
> 异常退出后重新启动不会再因 `RTNETLINK answers: File exists` 中断自动路由。
>
> **客户端与服务端不要运行在同一台主机上。** TUN 默认路由会影响本机所有进程，
> 包括服务端自身的出站连接：服务端连接目标主机会再次被客户端 TUN 拦截，形成
> 无限回环，表现为服务端不断接受连接、并发会话暴涨，最终报
> `接受连接失败 error=Too many open files (os error 24)`。
>
> 客户端会自动为系统 DNS 服务器（`/etc/resolv.conf` 及 systemd-resolved 的上游
> 服务器）添加绕过 TUN 的路由，让 `dns.mode = "client"` 下的解析保持本地直连，
> 避免多一次隧道往返；否则 UDP 查询也会被当作普通 UDP 代理到服务端。也可以用
> `route.exclude` 手动指定其他需要直连的网段，或用 `route.exclude_domains`
> 指定需要直连的域名（见下文「域名直连」）。

# Debian 打包（loach-server）
> 完整的安装流程、服务管理、升级/卸载与 Ubuntu Docker 容器验证步骤见 [`packaging/README.md`](packaging/README.md)。
仓库提供 `packaging/build-deb.sh`，可将 `loach-server` 打包为 `loach-server-${os}-${arch}-${version}.deb`（如 `loach-server-linux-amd64-1.0.0.deb`）：

```bash
# 版本号优先级：VERSION 环境变量 > 当前提交上的 v* 标签 > workspace Cargo.toml
./packaging/build-deb.sh
# 也可显式指定版本与输出目录
VERSION=1.0.0 OUTPUT_DIR=dist ./packaging/build-deb.sh
```

安装（需要 root）：

```bash
sudo apt install ./loach-server-linux-amd64-1.0.0.deb
# 或
sudo dpkg -i loach-server-linux-amd64-1.0.0.deb
```

安装过程通过 debconf 交互：

1. 输入 `loach_server.toml` 的路径，默认 `~/.loach/server/loach_server.toml`
   （以 sudo 安装时 `~` 为原始用户家目录，否则为 `/root`）。可以输入目录
   （以 `/` 结尾或已存在），会自动追加 `loach_server.toml`；也可以输入完整文件路径。
2. 确认是否立即启动服务。确认后安装程序会把示例配置
   （`/usr/share/loach-server/server.toml`）复制到该路径（文件已存在时保留原文件，
   新建文件权限为 600），并启用、启动 systemd 服务 `loach-server.service`，
   在后台持续转发数据，直到手动 `systemctl stop loach-server`。

管理命令：

```bash
sudo systemctl status loach-server
sudo systemctl restart loach-server   # 修改配置文件（特别是 token）后重启
sudo systemctl stop loach-server
sudo dpkg-reconfigure loach-server    # 重新选择配置文件路径
```

说明：

- 实际配置路径记录在 `/etc/loach-server/config-path`，systemd 服务通过
  `/usr/lib/loach-server/launcher` 读取该路径并启动 `/usr/bin/loach-server`。
- 服务默认以 root 运行，以便创建 ICMP socket（非 root 需要 `CAP_NET_RAW` 或放开
  `net.ipv4.ping_group_range`）；systemd 单元的 `LimitNOFILE` 设为 65536。可通过
  `/etc/default/loach-server` 设置 `RUST_LOG` 等环境变量。
- 卸载（`sudo apt remove loach-server`）会停止并禁用服务；`purge` 会删除
  `/etc/loach-server`，但不会删除用户指定路径下的配置文件。
- 非交互安装（`DEBIAN_FRONTEND=noninteractive`）使用默认路径和默认启动选项。

# 多路复用
客户端与服务端之间默认只建立少量长 TCP 连接，每条被拦截的 TCP 连接、DNS 查询
和 ICMP 请求都会在连接上打开一条独立的 yamux stream，因此新会话不再需要额外的
TCP 握手和 HMAC 握手。服务端为每条 stream 单独连接目标主机，stream 之间互不
影响；单条连接上的流控由 yamux 的滑动窗口完成。

```toml
# client.toml
[mux]
# 连接池上限与每条连接的最大并发 stream 数（1-256）
connections = 4
max_streams = 256
```

```toml
# server.toml
[server]
# 隧道连接上限、每条连接的 stream 上限、全局上游会话上限
max_connections = 64
max_streams = 256
max_sessions = 1024
```

- `mux.connections` 越大，单条 TCP 丢包造成的队头阻塞影响越小，但 fd 与握手开销
  也会增加；跨境链路建议保持默认 4。
- 客户端优先选择活跃 stream 最少的连接；所有连接都达到 `max_streams` 时按需
  新建连接，达到 `mux.connections` 后新会话等待已有 stream 释放。
- 服务端达到 `max_sessions` 时只拒绝新 stream，不会暂停 `accept`，也不会影响
  其他客户端；达到 `max_connections` 时暂停接受新的隧道连接。
- `max_sessions` 按「每条打开的目标连接 / UDP 会话」计数，浏览器 keep-alive、
  HTTP/3（QUIC）与后台进程会长期占用槽位。默认 1024，服务端进程的
  `ulimit -n` 建议至少 4096；频繁看到「等待上游会话槽位超时」时优先调大该值。
  资源受限的服务端可调小，但页面并发较高时可能出现资源加载失败。
- 服务端的 `max_streams` 不应小于客户端的 `mux.max_streams`，否则超出服务端
  上限的 stream 会被 yamux 重置。
- 隧道连接启用了 TCP keepalive（空闲 60 秒后每 20 秒探测一次）。连接断开时
  其上的 stream 会同时失败，客户端会从连接池移除该连接，后续会话自动重连。
- `timeout.idle_secs` 是**整条会话**的空闲时间：任一方向有数据都会重置计时器。
  纯下载或纯上传时，另一方向可能长时间没有应用层数据，但会话依然活跃，不会被
  `idle_secs` 中断。
- 协议版本已升级为 4。版本 3 起服务端在 mux 前言阶段返回自身能力（目前为
  是否具备 IPv6 出口）；版本 4 起握手帧携带时间戳与 128 位随机 nonce，并纳入
  HMAC 签名，服务端拒绝超出 `handshake_window_secs` 时钟窗口或 nonce 重复的
  握手，防止抓包重放。两端时钟需通过 NTP 等方式保持同步；旧版客户端与服务端
  不能互通，升级时请同时更新两端。
- 服务端 `handshake_window_secs`（默认 60 秒）是允许的双向时钟偏移，
  `replay_cache_max_entries`（默认 1048576）限制重放缓存大小；缓存满且没有
  过期条目时会拒绝新握手（fail closed），避免内存无界增长。

# TLS 传输加密
默认隧道是明文 TCP；启用 `[tls]` 后，客户端与服务端之间的每条 mux TCP 连接
都会先完成 TLS 握手，再发送 `LOACH` 前言与 yamux 帧。TLS 覆盖握手 token、代理
目标地址和全部代理流量，防止被动窃听与中间人篡改。

客户端使用**证书固定**（pinning）而不是 CA/域名校验：只需把服务端证书（PEM）
复制给客户端，客户端只信任这一张证书。证书可以自签名，CN/SAN 不需要匹配服务端
地址；轮换证书时必须同步更新所有客户端。

在服务端生成自签名证书：

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -nodes -days 3650 -subj "/CN=loach" -addext "subjectAltName=DNS:loach" \
  -keyout config/server.key -out config/server.crt
chmod 600 config/server.key
```

服务端配置：

```toml
# server.toml
[tls]
enabled = true
cert = "config/server.crt"
key = "config/server.key"
```

客户端配置（`server.crt` 从服务端复制；私钥只保留在服务端）：

```toml
# client.toml
[tls]
enabled = true
server_cert = "config/server.crt"
# TLS SNI；证书固定校验不依赖该名字
server_name = "loach"
```

- 服务端与客户端必须同时启用 TLS。服务端启用后，明文客户端会在 TLS 握手阶段
  被拒绝；反之明文服务端也无法被启用 TLS 的客户端连接。
- TLS 只负责传输加密和服务端身份；客户端身份仍由隧道握手的 HMAC token 校验，
  时间戳/nonce 重放保护继续生效。
- 固定证书的校验不检查有效期和域名：只要私钥安全，证书可以长期使用。更换证书
  后需要同步更新客户端配置并重启两端。
- 客户端如果收到与服务端配置不同的证书（中间人替换），会拒绝握手。

# UDP 代理
TUN 上的 UDP 数据报（QUIC、游戏、普通 DNS 等）按「源地址、源端口、目标地址、
目标端口」建立会话，每条会话在 mux 连接上打开一条 stream，隧道里的 `Data` 帧
就是一个完整的数据报。服务端用连通的 UDP socket 原样转发，不合并、不重排。

- 会话默认空闲 60 秒后关闭；发送队列满时丢弃新数据报（符合 UDP 语义）。
- 每条 UDP 会话在服务端占用一个上游会话槽位（`max_sessions`）和一个 socket
  文件描述符；大量 QUIC 连接时可相应调大 `max_sessions`。
- 目前只处理未分片的 IPv4 报文与不带扩展头的 IPv6 报文，其他 UDP 报文会被
  丢弃，可通过 debug 日志排查。
- 服务端返回的数据报超过 TUN MTU 时会丢弃，不做 IP 分片。
- `dns.mode = "server"` 时 UDP:53 仍走专用 DNS 路径，不会进入通用 UDP 代理。

# 域名直连
有些域名（例如内网服务、本地开发站点或无需代理的站点）不需要经过代理，可以直接
从原来的物理网卡访问。可在 `client.toml` 中用 `route.exclude_domains` 配置：

```toml
[route]
cidrs = ["0.0.0.0/0"]
exclude_domains = ["corp.internal", "*.example.com"]
```

客户端不再按解析出的 IP 绕过 TUN，而是在每条 TCP 连接的首个应用层请求中
识别实际访问的域名：

- HTTP/1.x：请求行中的绝对 URL、`CONNECT host:port`，或完整请求头里的 `Host`；
- HTTPS：TLS ClientHello 的 SNI。

命中 `exclude_domains` 的连接会从物理网卡直接连接原目标（Linux 使用
`SO_BINDTODEVICE`，Windows/macOS 绑定服务端对应的物理源地址尽力而为），
不经过 `loach-server`；未命中或无法识别的连接照常走隧道。首包识别最多等待
300ms：HTTP/HTTPS 客户端通常会立即发送请求，服务端先发言的协议（如 SMTP/
IMAP）会多等这段时间。

预连接、连接池空闲 socket 等场景下，TCP 已建立但首包可能在 300ms 之后才
发送。这类连接会先按隧道转发，但客户端会继续检查第一个上行数据：如果从中
识别出的域名命中 `exclude_domains`，且服务端还没有返回任何数据，客户端会
关闭隧道 stream 并改用物理网卡直连。服务端先发言的协议无法安全切换，会保持
隧道转发。

- 匹配语义：`example.com` 只匹配自身；`*.example.com` 匹配其子域名（至少
  多一级标签），**不匹配** `example.com` 本身。大小写不敏感，忽略末尾的点。
- `dns.mode = "server"` 时，命中 `exclude_domains` 的 DNS 查询按
  `dns.direct_resolve` 选择的来源解析，不读也不写服务端 DNS 缓存；解析失败时
  返回 `SERVFAIL`，不会回退到另一来源，避免把与配置策略不一致的地址用于直连。
  `dns.mode = "client"` 时由系统解析器正常解析。
  - `direct_resolve = "local"`（默认）：通过物理网卡直接查询客户端可达的本地
    DNS（`dns.local_upstream`，未配置时为系统配置中至少一个非回环 DNS 服务器，
    例如路由器或公共 DNS），得到客户端网络视角的结果。如果 `/etc/resolv.conf`
    只有 `127.0.0.53` 这类本机 stub 且未配置 `dns.local_upstream`，物理网卡
    直连解析不可用，这些域名会返回 `SERVFAIL`。
  - `direct_resolve = "server"`：把 DNS 查询经隧道交给服务端，由服务端使用
    自己的 `[dns] upstream` 解析后返回；拿到地址后连接仍由客户端物理网卡直连
    目标。适用于服务端 DNS 对客户端不可达，或需要与代理流量保持一致解析结果
    的场景。若服务端 DNS 返回的是仅服务端网络可达的地址，客户端直连仍会失败。
- 客户端本地上游（`dns.local_upstream`）只要求客户端可达，不需要与服务端的
  `[dns] upstream` 相同。客户端无法判断本地 DNS 本身是否被污染；需要可靠且与
  代理流量一致的解析结果时，请使用 `direct_resolve = "server"`。
- 只覆盖能识别域名的 HTTP/HTTPS TCP 连接。QUIC/HTTP3、ECH（加密 SNI）、ICMP
  以及非 HTTP/TLS 协议没有可用的域名信息，仍会经过 `loach-server`；需要按 IP
  直连的流量请写入 `route.exclude`。
- 直连依赖物理网卡/源地址信息；无法建立直连时，命中的连接会被拒绝，不会静默
  回退到代理。Linux 使用物理网卡名；Windows/macOS 使用物理源地址尽力而为。
- 每次 DNS 查询都会重新走配置的解析来源，域名切换到新地址（例如 CDN 轮换）后
  无需重启客户端。

# DNS 解析位置
默认由客户端本地解析 DNS（查询绕过 TUN、直接走物理网络）。如果希望应用拿到的
地址与服务端网络视角一致（例如服务端有区域 DNS、客户端与服务端 DNS 结果不同），
可以在客户端配置中改为由服务端解析：

```toml
[dns]
mode = "server"
# 可选：过滤 AAAA 查询，让双栈应用回退到 IPv4（当前拦截层只支持 IPv4）
filter_aaaa = true
```

开启后，客户端会拦截发往 DNS 服务器的 UDP 查询，经隧道交给服务端；服务端使用
自己的上游 DNS 解析并把原始响应返回，应用无感知。服务端的上游可通过
`config/server.toml` 的 `[dns] upstream` 指定（支持单个地址或地址列表），缺省使用
系统 resolv.conf 中所有可用地址作为回退：单次查询 2.5 秒超时会重试或切换到下一个
上游，总预算 8 秒（小于客户端 10 秒的等待时间），避免某个解析器丢包/不可达时所有
查询失败。

### 客户端的本地解析与直连域名解析来源

服务端自己的 `[dns] upstream` 只需要服务端可达（例如服务端内网 DNS 或
`127.0.0.53`），客户端不需要能访问它。客户端本地解析与 `exclude_domains`
的解析来源分别配置：

```toml
# config/client.toml
[dns]
mode = "server"
# 可选：客户端本地解析使用的 DNS，只需客户端可达；未配置时使用系统 DNS。
# 格式为 ip、ip:port、[ipv6]:port，支持单个字符串或字符串数组。
local_upstream = ["223.5.5.5", "8.8.8.8"]

# route.exclude_domains 命中域名的 DNS 解析来源：
#   local  = 通过物理网卡查询 local_upstream/系统 DNS（默认）
#   server = 经隧道交给服务端，使用服务端 [dns] upstream 解析
direct_resolve = "local"
```

```toml
# config/server.toml
[dns]
# 仅服务端使用的上游解析器，客户端无需可达
upstream = ["10.0.0.53"]
```

- `local_upstream` 只影响客户端自身发起的本地解析：域名形式的
  `server.address` 引导解析、`capture.filter` 中的主机名、`dns.mode = "client"`
  以及 `direct_resolve = "local"` 时的直连域名解析。这些查询通过物理网卡直接
  发出，不再读取宿主机的系统 DNS 配置；未配置时沿用系统 DNS 行为。
- `direct_resolve = "server"` 仅 `dns.mode = "server"` 时生效：直连域名的 DNS
  查询经隧道（复用 `TargetAddr::Dns` 会话）交给服务端解析，客户端拿到地址后
  仍从物理网卡直连目标。它不要求客户端能访问服务端的 DNS，也不依赖两端配置相同
  的地址。
- `server.address` 为域名时总是在建立隧道之前本地解析，不能委托给服务端；如果
  该域名只能由服务端 DNS 解析，请改为 IP 地址或配置客户端可达的
  `local_upstream` / 系统 DNS。
- 旧版的客户端 `[dns] upstream` 已拆分为 `local_upstream` 与 `direct_resolve`。

注意：这些配置只影响客户端自身发起的解析，不会改变系统应用（如 Chrome）向哪个
DNS 服务器发查询；`dns.mode = "server"` 下应用 DNS 查询仍需通过 TUN 拦截，Linux
上 `127.0.0.53` stub 与 Windows 上 DNS Client 按网卡绑定查询的绕过问题由
`dns.manage_resolver` 控制。

> **Linux 系统 resolver**：`127.0.0.53`（systemd-resolved stub）、IPv6 与链路
> 本地 DNS 服务器不会经过 TUN；浏览器通常会同时向多个 nameserver 查询并采用
> 最先返回的结果，本地 stub 返回的污染答案可能抢先。默认
> `dns.manage_resolver = true` 时，客户端会在运行期间临时把 `/etc/resolv.conf`
> 中这些条目移除，只保留非回环 IPv4 DNS（没有可用项时使用 `8.8.8.8`），退出时
> 恢复原文件。启动客户端后请重启浏览器，或清空其 DNS 缓存；系统网络重新配置
> 后 `/etc/resolv.conf` 可能被覆盖，需要重启客户端重新接管。设置
> `manage_resolver = false` 可关闭接管，但客户端会在检测到此类条目时输出警告。

> 无论客户端应用查询的是哪个 DNS 服务器（例如 `nslookup www.google.com 8.8.8.8`），
> `mode = "server"` 都只把查询内容经隧道送到服务端，由服务端使用 `[dns] upstream`
> 指定的解析器重新解析，**不会**使用客户端原本查询的 DNS 服务器。因此解析结果可能
> 与在服务端手动 `nslookup ... 8.8.8.8` 不同；需要一致时请把 `[dns] upstream` 设为
> 同一个服务器。服务端 debug 日志会输出查询域名和解析出的 A/AAAA 地址，客户端
> debug 日志会输出拦截到的域名与收到的地址，可直接核对是哪一侧的结果不一致。
>
> 另外，ICMP（`ping`）的目标地址来自客户端应用的解析结果，服务端只会向该地址
> 发送 Echo 请求，不会重新解析域名。

> **Windows 系统 resolver**：Windows DNS Client（`ping`、浏览器等
> `getaddrinfo` 使用的解析器）发 UDP 查询时会把套接字绑定到配置了该 DNS
> 服务器的网卡上，**不按路由表选路**；Windows 8.1+ 还会并行查询所有网卡的
> DNS 服务器。因此仅把系统 DNS 地址路由进 TUN 无法拦截系统解析，污染的响应
> 往往先从物理网卡返回（表现为 `nslookup 8.8.8.8` 结果正常，但 `ping` 域名
> 仍解析到被污染的地址）。默认 `dns.manage_resolver = true` 时，客户端会在
> 运行期间添加一条根命名空间（`.`）的 NRPT 规则，把系统 DNS 查询指向 TUN
> 子网内的虚拟 DNS 地址（不是本机接口地址，例如 `tun.address = "10.88.0.1/24"`
> 时为 `10.88.0.2`，否则会被内核本地回环而不会进入 TUN），同时把该地址设置
> 为 TUN 网卡的 DNS 服务器，查询进入 TUN 后交给服务端解析；退出时删除规则并
> 重置网卡 DNS。`nslookup` 不读取 NRPT，但它的查询仍按路由进入 TUN。为应对
> 崩溃或被强制结束等情况，客户端还会启动一个与主进程通过管道相连的独立守护
> 进程：主进程无论以何种方式退出，管道写端关闭后守护进程都会删除 NRPT 规则
> 并重置网卡 DNS；下次启动客户端时也会先清理带 loach 标记的遗留规则。设置
> `manage_resolver = false` 可关闭接管，但系统解析可能仍返回污染答案。
>
> **WSL 用户注意**：新版 WSL 默认开启 DNS 隧道（`dnsTunneling=true`），会把
> `10.255.255.254` 配置在 `lo` 上并监听 53 端口。该地址属于本机，`local` 路由
> 优先于 TUN 路由，DNS 查询不会进入 TUN，因此 `dns.mode = "server"` 对它不生效，
> 客户端启动时会输出相应警告。可在 Windows 的 `.wslconfig` 中加入
> `[wsl2]` 和 `dnsTunneling=false`，或在 `/etc/wsl.conf` 中设置
> `[network] generateResolvConf=false` 后把 `/etc/resolv.conf` 指向外部 DNS
> （例如 `nameserver 8.8.8.8`），让 DNS 查询作为真实报文进入 TUN。

> Windows 下如果启用了 DNS over HTTPS（Windows 11 的「加密 DNS」或浏览器自带的
> DoH），这部分查询是加密的 TCP/443 流量，客户端无法按 DNS 报文拦截，只会作为
> 普通 TCP 连接代理，`dns.mode = "server"` 对它们不生效。

`filter_aaaa = true` 时，客户端对 AAAA 查询不再请求服务端，而是直接返回
`NOERROR`/无记录的应答；`getaddrinfo`、`ping`、浏览器等会自然使用 A 记录。
该选项仅在 `mode = "server"` 时生效，且只过滤 QTYPE=AAAA 的查询。服务端没有
IPv6 出口时，客户端会自动启用该行为（见下文「IPv6 支持」）。

> 注意：`dns.mode = "server"` 会把系统 DNS 服务器的地址整体路由进 TUN，因此
> 发往该地址的 TCP:53（大响应回退）与 DoT:853 也会被当作普通 TCP 连接代理到
> 服务端。若 DNS 服务器是客户端内网的私网地址，服务端通常无法访问，这类连接
> 会失败；需要 TCP DNS/DoT 时请改用 `dns.mode = "client"`。其他 UDP 流量按
> 通用 UDP 代理处理。服务端解析模式下，客户端自身连接服务端使用启动时缓存的
> 地址，不再重新解析 DNS。

## DNS 结果缓存
`dns.mode = "server"` 时默认会把服务端解析出的 A/AAAA 结果缓存在本地：命中时
客户端直接合成应答，不再为每条查询打开隧道；过期后自动重新向服务端查询。

- 缓存遵守 DNS 应答中的 TTL（单条最长 24 小时），只缓存 `NOERROR` 的单问题
  A/AAAA 应答；HTTPS/SVCB、TXT 等记录类型仍原样转发，不参与缓存。
- 缓存键为 `(域名, A/AAAA)`，域名不区分大小写并忽略末尾的点。
- `route.exclude_domains` 中的域名不参与缓存：服务端模式下这些查询按
  `dns.direct_resolve` 解析（本地或经隧道），既不读取也不写入服务端 DNS
  缓存；解析失败时返回 `SERVFAIL`，避免 DNS 污染或策略不一致。
- 缓存文件缺省位于 `$XDG_CACHE_HOME/loach/dns.toml`（未设置时为
  `~/.cache/loach/dns.toml`），Windows 下位于 `%LOCALAPPDATA%\loach\dns.toml`。
  最多保留 4096 条，超出后淘汰最早过期的条目。可用 `[dns] cache_file` 指定其他
  路径，或用 `cache = false` 关闭缓存。
- 缓存文件损坏、版本不符或不存在时会自动从空缓存开始，不影响代理；异步写入
  使用临时文件 + rename 原子替换，进程异常退出最多丢失一个刷新周期（10 秒）
  的更新。
- 缓存文件记录了生成它的服务端地址；每次以 `mode = "server"` 启动客户端时都会
  删除磁盘上的旧缓存文件（无论 `cache` 是否开启），本次会话重新建立缓存，避免
  复用上次运行、旧服务端/旧区域或被污染的解析结果。
- `mode = "server"` 启动时，客户端还会尽力清空系统 DNS 缓存（Linux 依次尝试
  `resolvectl flush-caches`、`nscd -i hosts`；Windows 使用 `ipconfig /flushdns`；
  macOS 使用 `dscacheutil -flushcache` 与 `killall -HUP mDNSResponder`）。
  **浏览器自带的 DNS 缓存（如 Chrome）不受影响**，切换服务端后建议重启浏览器
  或清空其 DNS 缓存，避免继续使用旧区域解析出的地址。

## IPv6 支持
拦截层现已支持 IPv6，与 IPv4 共用同一套隧道：

- 在 `[tun]` 中配置 `ipv6_address`（例如 `fd00::1/64`）后，客户端会为该 TUN
  设备添加 IPv6 地址；未配置时 IPv6 流量不会进入 TUN。
- 在 `route.cidrs` 中加入需要代理的 IPv6 网段，例如 `2000::/3`（全球单播）和
  `fc00::/7`（ULA）。不建议直接使用 `::/0`，否则链路本地（`fe80::/10`）和
  组播（`ff00::/8`）也会被路由进 TUN，可能影响邻居发现与 mDNS。
- 服务端启动时会检测自身是否具备 IPv6 出口（通过 IPv6 UDP 路由查询完成，
  不会实际发包），并在 mux 前言阶段告知客户端。
- 如果服务端没有 IPv6 出口，客户端会**自动过滤 AAAA 查询**并**跳过 IPv6 TUN
  地址与路由**，无需手动删除 `tun.ipv6_address` 或 `route.cidrs` 中的 IPv6
  网段。`dns.mode = "client"` 时客户端拦截不到 DNS，无法过滤 AAAA，此时只会
  跳过 IPv6 TUN，IPv6 流量将直接走物理网络。
- 客户端没有配置可用的 `tun.ipv6_address`（或地址配置失败），或 `route.cidrs`
  中没有 IPv6 网段时，即使服务端支持 IPv6，`dns.mode = "server"` 也会自动过滤
  AAAA 查询，避免应用改用不经过 TUN 的物理 IPv6 连接；`dns.mode = "client"`
  无法过滤，会输出警告，此时应用的 IPv6 流量会绕过代理。需要完整代理 IPv6 时
  请同时配置 `tun.ipv6_address` 和 IPv6 网段。
- 能力探测在安装 TUN 路由之前用物理网络完成。若探测失败（服务端不可达或版本
  过旧），客户端按「服务端支持 IPv6」处理并输出警告。
- 服务端地址与 `route.exclude` 中的 IPv6 地址会自动安装绕过 TUN 的路由
  （Linux/Windows）；macOS 仍需手动配置。`route.exclude_domains` 按应用层
  域名匹配，不再为 IPv6 地址安装绕过路由。

如果 `route.cidrs` 包含 IPv6 网段但没有配置可用的 `tun.ipv6_address`，客户端会
跳过 IPv6 TUN 路由并输出 debug 日志，避免把 IPv6 流量送进没有地址的 TUN。

服务端具备 IPv6 出口且客户端启用了 IPv6 代理（可用的 `tun.ipv6_address` +
`route.cidrs` 中的 IPv6 网段）时不需要 `filter_aaaa`；如果仍希望应用只使用
IPv4，可以保留该选项（仅在 `dns.mode = "server"` 时生效）。服务端没有 IPv6
出口，或客户端没有启用 IPv6 代理时，客户端会自动启用 AAAA 过滤。

# ICMP（ping）支持
客户端会拦截发往 TUN 的 ICMP Echo Request，通过隧道交给服务端，由服务端向真实目标发送 ICMP 请求并回传结果，因此 `ping` 反映的是「经代理链路」的真实可达性与 RTT。

- 服务端需要能创建 ICMP socket：Linux 下通常依赖非特权 ping（`net.ipv4.ping_group_range` 覆盖服务端进程的 GID），否则需要以 root 或带 `CAP_NET_RAW` 运行；
- `ping` 的目标地址由客户端解析得到（`dns.mode = "client"` 时为客户端本地 DNS）；
  服务端只向该地址发送 Echo 请求。两侧 DNS 结果不同时，目标地址自然也会不同；
- 这是应用层转发，`ping` 显示的 TTL 为合成值（64），不代表真实跳数；
- 目标不可达时表现为 ping 丢包，服务端 debug 日志会给出具体原因；
- IPv6 ICMP 的协议与报文构造已支持；需要在 `[tun]` 配置 `ipv6_address`，并把
  对应 IPv6 网段加入 `route.cidrs`。

# 抓包调试
机器上后台进程较多时，可以用 `[capture] filter` 按 tcpdump 风格表达式筛选，
只记录关心的流量：

```toml
[capture]
# 只记录 curl 访问 example.com 的 HTTPS 流量
filter = "tcp and port 443 and process curl and domain example.com"
```

支持的条件：

| 条件 | 说明 |
| --- | --- |
| `tcp` / `udp` / `icmp` | 传输层协议 |
| `ip` / `ip6` | IP 版本 |
| `host <ip\|hostname>` / `net <cidr>` | 源或目的地址，可加 `src` / `dst` 前缀 |
| `port <n>` / `portrange <a>-<b>` | 源或目的端口，可加 `src` / `dst` 前缀 |
| `domain <name>` | 匹配该域名及其子域名 |
| `process <name>` | 进程名（仅 Linux） |
| `app dns\|tls\|http\|quic\|ssh` | 应用层协议 |

`and`、`or`、`not` 与括号可以自由组合。命中的包会输出协议、源/目的地址与
端口、进程（PID）、域名与应用层协议。

- 配置了 `capture.filter` 时：流的进程/域名/应用层协议首次发现或发生变化时
  输出一条 `info` 日志（默认级别即可看到）；同一连接上的后续命中包降为
  `trace`，避免下载大文件时逐包写日志拖慢 TUN 处理。`per_packet = true` 时
  每条命中包都输出 `info`。
- 没有配置 `filter` 时，抓包解析只在 `debug`/`trace` 级别进行；默认 `info`
  级别几乎不增加每包开销。
- `host` 支持 IP 或主机名；主机名在安装 TUN 路由前用客户端本地 DNS 解析一次
  （与 tcpdump 一致），解析出的所有 A/AAAA 地址都会参与匹配。解析失败会直接
  报错退出。`dns.mode = "server"` 时服务端视角的地址可能与此不同，这种场景请
  改用 `domain` 按域名匹配。
- 域名优先从报文内容提取：DNS 问题名、TLS ClientHello 的 SNI、HTTP Host；
  提取不到时用 `dns.mode = "server"` 的 DNS 缓存把目的 IP 反查成域名。
- `process` 按 TCP/UDP 四元组读取 `/proc/net/{tcp,tcp6,udp,udp6}` 与
  `/proc/*/fd`，按流缓存 10 秒、每 2 秒刷新 socket 表；当前仅 Linux 支持。
- 应用层协议通过端口与首包特征识别（TLS `0x16 0x03`、HTTP 方法、DNS 头、
  QUIC long header、SSH 端口）。
- 过滤只影响日志，不改变哪些流量被代理。

# 插件与链路监测

项目内置可选的插件框架（`loach-plugin`），核心转发逻辑不依赖具体插件；
插件在独立 task 中运行，启动失败或运行出错只记录告警，不影响代理转发。
当前内置 **Monitor** 插件，用于周期测量客户端与服务端之间的隧道链路质量：

- RTT 最小值 / 平均值 / 最大值、抖动与丢包率（通过 `TargetAddr::Monitor`
  独立 stream 上的 Ping/回显测量）
- 上行与下行吞吐（按配置数据量在隧道内发送/接收并计时）
- 服务端进程 uptime 信息

客户端配置（默认关闭，开启后会占用少量隧道带宽）：

```toml
[plugins.monitor]
enabled = true
interval_secs = 60
ping_count = 5
upload_kb = 256
download_kb = 512
# 可选：本地只读指标接口，GET /metrics 返回最近一次探测的 JSON
# listen = "127.0.0.1:9090"
```

服务端配置（客户端启用时必须同时开启）：

```toml
[plugins.monitor]
enabled = true
```

每轮探测结果以 info 级别日志输出：

```text
monitor: rtt_min=23.1ms rtt_avg=28.4ms rtt_max=41.2ms jitter=5.3ms loss=0.0% upload=12.4Mbps download=38.7Mbps
```

Monitor 探测会话使用现有 HMAC 握手鉴权，服务端未开启该插件时会关闭会话；
单次测速最大 64 MiB，可通过 `upload_kb` / `download_kb` 设为 0 关闭某一方向，
避免影响正常代理流量。

使用 `RUST_LOG=loach_client=info` 或 `RUST_LOG=loach_server=info` 按模块过滤日志时，
程序会自动补充 `loach_plugin=info`，无需手动添加即可看到插件启动和监测日志。
客户端与服务端都需要更新到支持 `TargetAddr::Monitor` 的版本，并同时开启
`[plugins.monitor] enabled = true`；若全部 ping 失败，日志会给出对应提示。

# 性能调优
- **TUN MTU 建议设为 9000**。TUN 是本地虚拟接口，报文不会直接进入物理链路；
  较大的 MTU 能让本地应用与用户态协议栈之间使用更大的 TCP 段，显著减少每包
  处理、校验和与 syscall 次数。默认与示例配置均为 9000，最小 1280；如遇少数
  应用兼容性问题可回退到 1500。
- 转发层每次读写 64 KiB，yamux 的 `split_send_size` 也是 64 KiB，减少帧头、
  flush 与连接驱动调度开销。
- 用户态协议栈为每条 TCP 连接显式使用 64 KiB/方向的收发窗口（库默认约
  320 KiB/份，单连接约 1.3 MiB；现在单条约 256 KiB）。并发转发的本地连接数
  限制为 `mux.connections × mux.max_streams`，超出时 acceptor 等待而不是无限
  创建任务；内存紧张时可调小这两个值。
- 大流量排查时避免 `RUST_LOG=...=trace` 或 `[capture] per_packet = true`：
  逐包日志会同步格式化并写 stdout，明显拖慢 TUN 处理。
- 跨境/高延迟链路下载大文件时，先确认客户端与服务端之间的实际带宽与 RTT
  （例如 `iperf3`），并把 `ulimit -n`、`max_sessions` 与链路带宽一起评估。
- Linux 上还可以进一步用支持 GSO/GRO 批处理的 TUN 实现（如 `tun-rs`）替换
  当前逐包读写的 `tun`，在高吞吐场景下可显著减少 syscall 次数。

# 日志排查
默认只输出 `info` 级别日志（启动、路由安装、会话错误等；配置了
`[capture] filter` 时还包括抓包命中的流状态变化）。逐条 TCP 连接、UDP 数据报、
DNS 查询与 ICMP 请求的拦截日志属于 `debug`/`trace`，因此正常浏览时不会刷屏。
时间戳使用系统本地时区（RFC 3339，含时区偏移）。
排查“包在哪一步丢失/失败”时，用 `RUST_LOG` 打开 `debug`（每条连接的关键阶段），
需要逐包排查时使用 `trace`：

```bash
# 客户端：TUN 收发包、拦截连接、隧道连接/握手、双向转发各阶段
RUST_LOG=loach_client=debug ./target/debug/loach-client config/client.toml

# 服务端：接受连接、等待握手、鉴权、连接目标、转发与关闭各阶段
RUST_LOG=loach_server=debug ./target/debug/loach-server config/server.toml

# 逐包日志（流量较大时慎用）
RUST_LOG=loach_client=trace,loach_server=trace ./target/debug/loach-client config/client.toml
```

> 服务端端口暴露在公网时，端口扫描、HTTP/TLS 探测，以及客户端地址或端口
> 填错都会连上来。服务端首先读取 6 字节 mux 前言（`LOACH` + 协议版本）：
> 魔数不匹配的连接会直接关闭，进程内第一次用 `warn` 提示原因，后续只在
> `debug` 级别记录，不再显示为「会话异常结束」。前言版本不匹配说明客户端
> 与服务端版本不一致，会单独输出 `warn` 提示同时升级。进入 yamux 后，
> 每条 stream 的首帧仍是握手帧，使用 4 KiB 的帧长上限（正常握手帧最长约
> 0.5 KiB），过大的非隧道帧会在 stream 级别被拒绝。

日志颜色默认按输出目标自动判断（终端下着色、重定向到文件时不着色），
也可以用 `--color` 显式控制，或使用标准的 `NO_COLOR` 环境变量：

```bash
# 关闭颜色（适合写入文件或日志采集）
./target/debug/loach-client --color=never config/client.toml
./target/debug/loach-server --no-color config/server.toml

# 强制着色（例如通过管道交给支持 ANSI 的工具）
./target/debug/loach-server --color=always config/server.toml

# 等价的环境变量方式
NO_COLOR=1 ./target/debug/loach-client config/client.toml
```

`--color`、`--no-color` 与配置文件路径的先后顺序可以任意排列。

# 当前进度
- [x] Cargo workspace 与 `common` / `client` / `server` 基础结构
- [x] 隧道协议帧、帧编解码与握手鉴权（HMAC-SHA256，含时间戳/nonce 防重放）
- [x] 客户端 / 服务端配置解析与校验
- [x] 服务端握手校验、连接目标主机与双向数据转发
- [x] 客户端握手连接与本地流双向转发
- [x] 客户端 TUN 虚拟网卡拦截（`tun` + `netstack-smoltcp`）
- [x] ICMP Echo 拦截（`ping` 经服务端真实探测目标）
- [x] UDP 数据报代理（QUIC 等，含会话表与空闲回收）
- [x] DNS 解析位置可选（客户端本地 / 服务端解析）
- [x] 服务端 DNS 模式下的 AAAA 过滤（可选；IPv6 代理已支持，通常不需要开启）
- [x] 服务端 DNS 结果本地缓存（TTL、文件持久化；直连域名绕过缓存）
- [x] 按域名直连（HTTP Host/URL、TLS SNI 应用层识别；命中后从物理网卡直连，不按 IP 绕过 TUN）
- [x] tcpdump 风格抓包过滤（域名/应用协议/Linux 进程归属）
- [x] IPv6 代理（`tun.ipv6_address` + IPv6 TUN 路由，TCP/UDP/DNS/ICMP 全链路）
- [x] 服务端 IPv6 能力协商；服务端无 IPv6 出口时客户端自动过滤 AAAA 并跳过 IPv6 TUN
- [x] Linux 自动路由安装与清理（含服务端地址防回环、异常退出残留清理）
- [x] 服务端识别并忽略非隧道流量（端口扫描、HTTP/TLS 误连）
- [x] yamux 多路复用（连接池、单连接多 stream、DNS/ICMP 复用）
- [x] Windows 自动路由（PowerShell `NetRoute`，含服务端与 DNS 排除）
- [ ] macOS 自动路由
- [ ] 客户端 Linux 透明代理拦截（`interceptor::tproxy`）
- [x] TLS 传输加密（每条 mux 连接一条 TLS 会话，yamux 运行在 TLS 内；客户端固定服务端证书）
- [x] 握手 token 加入时间戳 / nonce 防重放
- [x] 可选插件框架与 Monitor 链路监测插件（RTT/抖动/丢包/上下行吞吐）