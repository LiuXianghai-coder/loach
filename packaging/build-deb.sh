#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

# 版本号优先级：VERSION 环境变量 > 当前提交上的 v* 标签 > workspace Cargo.toml。
if [ -n "${VERSION:-}" ]; then
    version=$VERSION
elif tag=$(git describe --tags --exact-match --match 'v*' 2>/dev/null); then
    version=$tag
else
    version=$(grep -m1 '^version' Cargo.toml | sed -E 's/.*"([^"]+)".*/\1/')
fi
version=${version#v}

if [ -z "$version" ]; then
    echo "无法确定版本号，请设置 VERSION 环境变量" >&2
    exit 1
fi

os=$(uname -s | tr '[:upper:]' '[:lower:]')
architecture=$(dpkg --print-architecture)
output_dir=${OUTPUT_DIR:-$repo_root}
output="$output_dir/loach-server-${os}-${architecture}-${version}.deb"

echo "==> 构建 loach-server ${version} (${os}-${architecture})"
cargo build --release -p loach-server --locked

binary=target/release/loach-server
if [ ! -x "$binary" ]; then
    echo "未找到构建产物: $binary" >&2
    exit 1
fi

staging=$(mktemp -d)
trap 'rm -rf "$staging"' EXIT
# mktemp 默认 0700，数据包根目录必须是 0755。
chmod 0755 "$staging"

install -d "$staging/DEBIAN" \
    "$staging/usr/bin" \
    "$staging/usr/lib/loach-server" \
    "$staging/usr/lib/systemd/system" \
    "$staging/usr/share/loach-server" \
    "$staging/usr/share/doc/loach-server"

install -m 0755 "$binary" "$staging/usr/bin/loach-server"
if command -v strip >/dev/null 2>&1; then
    strip "$staging/usr/bin/loach-server" || true
fi
install -m 0755 packaging/debian/launcher "$staging/usr/lib/loach-server/launcher"
install -m 0644 packaging/debian/loach-server.service \
    "$staging/usr/lib/systemd/system/loach-server.service"
install -m 0644 config/server.toml "$staging/usr/share/loach-server/server.toml"
install -m 0644 README.md "$staging/usr/share/doc/loach-server/README.md"

for script in config postinst prerm postrm; do
    install -m 0755 "packaging/debian/$script" "$staging/DEBIAN/$script"
done
install -m 0644 packaging/debian/templates "$staging/DEBIAN/templates"

installed_size=$(du -sk "$staging/usr" | cut -f1)

cat > "$staging/DEBIAN/control" <<EOF
Package: loach-server
Version: $version
Section: net
Priority: optional
Architecture: $architecture
Maintainer: xhliu <1900327840@qq.com>
Depends: debconf (>= 0.5) | debconf-2.0, libc6 (>= 2.34), libgcc-s1
Installed-Size: $installed_size
Description: Loach proxy server
 Loach is a TCP/UDP/DNS/ICMP proxy with a TUN-based client and a
 multi-stream server. This package installs loach-server as a systemd
 service and prompts for the configuration file location on install.
EOF

# 生成 md5sums（忽略不存在的目录）。
(
    cd "$staging"
    find usr -type f -exec md5sum {} + | sort -k2
) > "$staging/DEBIAN/md5sums"

mkdir -p "$output_dir"
dpkg-deb --root-owner-group --build "$staging" "$output"
echo "==> 已生成: $output"
