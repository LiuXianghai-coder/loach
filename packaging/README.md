# loach-server Debian 打包与安装

本文档说明如何把 `loach-server` 打包为 `loach-server-${os}-${arch}-${version}.deb`，以及安装后如何配置路径、作为 systemd 服务运行和验证安装结果。

## 目录结构

```text
packaging/
├── build-deb.sh              # 构建 .deb 的入口脚本
├── README.md                 # 本文档
└── debian/
    ├── config                # debconf 配置脚本（询问配置路径与是否启动服务）
    ├── templates             # debconf 问题模板
    ├── postinst              # 解包后：创建配置、记录路径、启用并启动服务
    ├── prerm                 # 卸载前：停止并禁用服务
    ├── postrm                # 卸载后：清理 /etc/loach-server（purge）
    ├── loach-server.service  # systemd 服务单元
    └── launcher              # 读取配置路径并 exec /usr/bin/loach-server
```

## 构建安装包

在仓库根目录执行：

```bash
./packaging/build-deb.sh
```

构建产物位于仓库根目录，文件名格式为 `loach-server-${os}-${arch}-${version}.deb`：

- `${os}`：操作系统类型，取自 `uname -s` 的小写形式（如 `linux`）；
- `${arch}`：CPU 架构，取自 `dpkg --print-architecture`（如 `amd64`、`arm64`）；
- `${version}`：版本号。

例如：`loach-server-linux-amd64-1.0.0.deb`。

版本号按以下优先级确定：

1. 环境变量 `VERSION`（例如 `VERSION=1.0.0`，允许带 `v` 前缀）；
2. 当前提交上的 `v*` 标签（例如 `v1.0.0` → `1.0.0`）；
3. workspace `Cargo.toml` 中的 `version` 字段。

也可以指定输出目录：

```bash
VERSION=1.0.0 OUTPUT_DIR=dist ./packaging/build-deb.sh
```

脚本会执行 `cargo build --release -p loach-server --locked`，并将二进制、systemd 单元、启动器、示例配置、文档和维护脚本打包进 `.deb`。

## 包内文件

| 路径 | 说明 |
| --- | --- |
| `/usr/bin/loach-server` | 服务端二进制 |
| `/usr/lib/loach-server/launcher` | 读取 `/etc/loach-server/config-path` 并以该路径启动二进制 |
| `/usr/lib/systemd/system/loach-server.service` | systemd 服务单元 |
| `/usr/share/loach-server/server.toml` | 示例配置文件模板 |
| `/usr/share/doc/loach-server/README.md` | 项目说明文档 |
| `/etc/loach-server/config-path` | 安装时生成，记录用户选择的配置文件绝对路径 |

实际的配置文件位于用户在 debconf 中指定的路径，默认 `~/.loach/server/loach_server.toml`（用 `sudo` 安装时 `~` 为原始用户家目录，否则为 `/root`）。如果目标文件不存在，安装时会从 `/usr/share/loach-server/server.toml` 复制一份（权限 `600`）；已存在的文件不会被覆盖。

## 安装流程

### 使用 apt 安装（推荐）

```bash
sudo apt install ./loach-server-linux-amd64-1.0.0.deb
```

### 使用 dpkg 安装

```bash
sudo dpkg -i loach-server-linux-amd64-1.0.0.deb
# 如提示缺少依赖：
sudo apt-get install -f
```

### debconf 交互步骤

安装过程中会依次询问两个问题：

1. **`Path to the loach-server configuration file:`**
   - 默认值为 `~/.loach/server/loach_server.toml`（会展开为绝对路径）。
   - 可以输入目录路径（以 `/` 结尾或已存在的目录），此时会自动在目录中创建 `loach_server.toml`。
   - 也可以输入完整的文件路径，自定义配置文件名和位置。
2. **`Start the loach-server service after configuration?`**
   - 默认 `true`：确认后安装程序会启用并启动 `loach-server.service`，在后台持续转发数据，直到手动停止。
   - 选择 `false`：只写入配置和路径记录，不启动服务，便于先编辑配置再手动启动。

安装完成后（`postinst`）会：

1. 创建配置目录并写入配置（若不存在）；
2. 把配置文件的绝对路径写入 `/etc/loach-server/config-path`；
3. 执行 `systemctl daemon-reload`；
4. 首次安装且用户确认启动时，`systemctl enable` 并 `systemctl restart loach-server.service`；
5. 输出配置路径，并提示修改 `token` 等配置后执行 `sudo systemctl restart loach-server`。

非交互安装（`DEBIAN_FRONTEND=noninteractive`）会使用默认路径和默认启动选项。

### 重新选择配置路径

```bash
sudo dpkg-reconfigure loach-server
```

若服务原本处于运行状态，重新配置后会自动重启以使用新路径；若服务原本是手动停止的，则不会被强行启动。

## 服务管理

```bash
sudo systemctl status loach-server
sudo systemctl start loach-server
sudo systemctl stop loach-server
sudo systemctl restart loach-server
sudo systemctl enable loach-server
sudo systemctl disable loach-server
```

服务单元说明：

- `ExecStart=/usr/lib/loach-server/launcher`，launcher 读取 `/etc/loach-server/config-path` 后执行 `/usr/bin/loach-server <config>`；
- `Restart=on-failure`、`RestartSec=3`：异常退出自动重启，`systemctl stop` 不会触发重启；
- `LimitNOFILE=65536`：满足服务端默认 `max_sessions = 1024` 等并发需求；
- 默认以 root 运行，便于创建 ICMP socket（非 root 需要 `CAP_NET_RAW` 或放开 `net.ipv4.ping_group_range`）；
- 可通过 `/etc/default/loach-server` 设置 `RUST_LOG` 等环境变量。

> 若在配置中启用 TLS 并使用相对路径的 `cert`/`key`，systemd 服务的工作目录默认为 `/`，建议填写绝对路径。

## 升级与卸载

- **升级**：重新构建并 `sudo apt install ./loach-server-<os>-<arch>-<new-version>.deb`。`postinst` 仅在服务原本运行时重启服务，不会覆盖手动停止状态；已有配置文件保持不变。
- **卸载（保留配置）**：

  ```bash
  sudo apt remove loach-server
  ```

  会停止并禁用服务，删除安装的程序文件；`/etc/loach-server/config-path` 与用户指定路径下的配置文件保留。

- **彻底卸载**：

  ```bash
  sudo apt purge loach-server
  ```

  额外删除 `/etc/loach-server`；用户指定路径下的配置文件不会被删除，需要手动清理。

## 在 Ubuntu Docker 容器中验证

使用带 systemd 的 Ubuntu 容器验证完整安装与服务生命周期。容器内以 root 身份安装，配置默认路径为 `~/.loach/server/loach_server.toml`，即 `/root/.loach/server/loach_server.toml`；父目录不存在时 `postinst` 会自动创建。

先构建带 systemd 的测试镜像：

```bash
cat > /tmp/loach-systemd.Dockerfile <<'EOF'
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y systemd systemd-sysv dbus iproute2 \
 && rm -rf /var/lib/apt/lists/*
EOF

docker build -t loach-systemd-test -f /tmp/loach-systemd.Dockerfile .
```

启动容器：

```bash
docker run -d --name loach-test \
  --privileged \
  --cgroupns=host \
  -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  -v "$PWD/loach-server-linux-amd64-1.0.0.deb:/tmp/loach-server.deb:ro" \
  loach-systemd-test /sbin/init

docker exec -it loach-test bash
```

容器内执行：

```bash
systemctl is-system-running --wait

apt-get update
DEBIAN_FRONTEND=readline apt-get install -y /tmp/loach-server.deb
```

安装时保持默认配置路径 `~/.loach/server/loach_server.toml`（容器内即
`/root/.loach/server/loach_server.toml`），并确认启动服务。然后验证：

```bash
cat /etc/loach-server/config-path
# 预期输出: /root/.loach/server/loach_server.toml

CONFIG_FILE=$(cat /etc/loach-server/config-path)
ls -l "$CONFIG_FILE"
head -20 "$CONFIG_FILE"

systemctl is-enabled loach-server      # enabled
systemctl is-active loach-server       # active
systemctl status loach-server --no-pager

ss -ltnp | grep 8443                   # 监听 0.0.0.0:8443
```

验证修改配置后重启、手动停止、重新配置路径与卸载：

```bash
CONFIG_FILE=$(cat /etc/loach-server/config-path)
sed -i 's/token = "change-me"/token = "test-token"/' "$CONFIG_FILE"
systemctl restart loach-server
systemctl is-active loach-server       # active

systemctl stop loach-server
systemctl is-active loach-server || echo "已停止"
systemctl start loach-server
systemctl is-active loach-server       # active

dpkg-reconfigure loach-server          # 可重新选择配置路径，默认仍为 ~/.loach/server/loach_server.toml
cat /etc/loach-server/config-path

apt-get remove -y loach-server
ls -l "$CONFIG_FILE"                   # 用户配置保留
apt-get purge -y loach-server
ls /etc/loach-server 2>&1 || echo "已清理"
```

退出并清理容器：

```bash
exit
docker rm -f loach-test
```

### 常见排查

- `docker pull` 失败时检查 `~/.docker/config.json` 中的凭据（`credsStore`）与代理配置；容器内无法更新 apt 时检查 Docker 网络/代理设置，必要时尝试 `--network host`。
- 如果 `postinst` 提示未检测到 systemd，请确认容器以 `/sbin/init` 启动并挂载了 cgroup（上面的 `docker run` 参数）。
