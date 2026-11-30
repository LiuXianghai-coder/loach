# 项目介绍
`Loach` 是一个基于 "TUN 虚拟网卡" 的代理网络请求的中转程序, 通过在客户端创建虚拟网卡的方式, 将所有请求流量路由到虚拟网卡发送给服务端, 服务端通过解析 TCP 的头部信息, 得到需要发送的目的地址再发送实际的请求, 得到响应后再返回给客户端。所有代理会话通过 yamux 复用在少量长 TCP 连接上，避免为每条连接重新握手。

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
│       │   ├── packet.rs       # IP/UDP 校验和等报文工具
│       │   └── tproxy.rs       # (方案B) Linux 透明代理与 SO_ORIGINAL_DST 提取
│       └── tunnel.rs           # 与 Server 建立连接、握手与隧道转发
└── server/                     # 服务端二进制程序（运行在远程代理服务器）
    ├── Cargo.toml
    └── src/
        ├── lib.rs              # 服务端模块入口
        ├── main.rs             # 入口、端口监听、优雅停机（Graceful Shutdown）
        ├── config.rs           # 服务端配置解析与校验
        ├── session.rs          # 校验握手，解析目标地址并发起真实 TCP 连接
        ├── icmp.rs             # 服务端 ICMP Echo 探测
        ├── dns.rs              # 服务端 DNS 解析（转发上游）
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
| 传输加密       | tokio-rustls（可选）                     | 为公网传输提供 TLS 加密（尚未实现）                          |
| 配置与日志     | serde、toml、tracing、tracing-subscriber | 解析 TOML 配置文件，输出高性能结构化异步日志                 |
| 错误处理       | anyhow（应用层）、thiserror（库层）      | 简化异步任务中的错误传播与协议解析异常定义                   |

# 整体工作流程
1. 流量捕获（Client）：本机浏览器发起 HTTP 请求 -> 被 TUN 网卡或 iptables 拦截 -> Client 提取出真实目标地址（例如 93.184.216.34:80）。
2. 隧道封装（Client -> Server）：Client 与 Server 建立少量长连接，每条代理会话在连接上打开一条 yamux stream，先发送一个握手头帧（包含校验 Token、目标 IP 和端口），随后源源不断地转发应用层 TCP 载荷。
3. 代为请求（Server -> Target）：Server 校验 Token 并解析出目标地址 93.184.216.34:80，使用 TcpStream::connect 向真实目标服务器建立连接。
4. 双向透传（Full-Duplex Relay）：连接建立后，Server 调用 tokio::io::copy_bidirectional，将 Client 的请求发给目标服务器，同时将目标服务器的 HTTP 响应原路写回隧道，最终返回给本机浏览器
