//! 服务端 DNS 解析结果的本地缓存。
//!
//! `dns.mode = "server"` 时，DNS 查询由服务端解析。为了减少隧道往返，客户端
//! 把 A/AAAA 结果按 `(域名, 记录类型)` 缓存在内存与文件中，并遵守应答中的
//! TTL。缓存命中时直接在客户端合成应答，不再打开 mux stream。
//!
//! `route.exclude_domains` 命中的域名不参与缓存：查询只走物理网卡上的本地
//! DNS，既不读取也不写入服务端缓存，避免服务端视角或被污染的地址被复用。
//! 缓存只是加速手段，文件缺失或损坏时会自动退化为「每次都回源服务端」。

use std::{
    collections::HashMap,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        RwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use loach_common::dns::AnswerRecord;
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

/// A 记录的 QTYPE。
pub const DNS_TYPE_A: u16 = 1;
/// AAAA 记录的 QTYPE。
pub const DNS_TYPE_AAAA: u16 = 28;

/// 缓存文件格式版本；不匹配时丢弃整个文件重新开始。
const CACHE_VERSION: u32 = 2;
/// 内存与文件中的最大条目数，超出后优先淘汰最早过期的条目。
const MAX_ENTRIES: usize = 4096;
/// 单条缓存的最长存活时间（秒）,避免异常的超大 TTL 长期占位。
const MAX_TTL: u32 = 24 * 60 * 60;

/// 一次缓存命中的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedAnswer {
    pub addresses: Vec<IpAddr>,
    /// 剩余 TTL（秒），用于合成 DNS 应答。
    pub ttl: u32,
}

#[derive(Debug, Clone)]
struct MemoryEntry {
    addresses: Vec<IpAddr>,
    /// 过期时间（Unix 秒）。
    expires_at: u64,
}

/// 进程内 DNS 缓存；`path` 为 `None` 时只缓存不落盘。
pub struct DnsCache {
    entries: RwLock<HashMap<(String, u16), MemoryEntry>>,
    path: Option<PathBuf>,
    /// 生成该缓存的 loach-server 标识；切换服务端时丢弃旧条目。
    server: Option<String>,
    dirty: AtomicBool,
}

impl DnsCache {
    /// 只使用内存、不落盘的缓存（用于关闭缓存或测试）。
    pub fn disabled() -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
            path: None,
            server: None,
            dirty: AtomicBool::new(false),
        }
    }

    /// 从 `path` 读取缓存；文件不存在、损坏或版本不符时从空缓存开始。
    #[cfg(test)]
    pub fn load(path: Option<PathBuf>) -> Self {
        Self::load_with_server(path, None)
    }

    /// 从 `path` 读取属于 `server` 的缓存。
    ///
    /// 缓存文件记录了生成它的服务端地址；切换到另一台/另一区域的服务端后
    /// 旧地址缓存会被丢弃（不同区域的 DNS 视角可能不同）。
    pub fn load_for_server(path: Option<PathBuf>, server: &str) -> Self {
        Self::load_with_server(path, Some(server.to_owned()))
    }

    fn load_with_server(path: Option<PathBuf>, server: Option<String>) -> Self {
        let cache = Self {
            entries: RwLock::new(HashMap::new()),
            path,
            server,
            dirty: AtomicBool::new(false),
        };
        if let Some(path) = cache.path.as_deref() {
            cache.read_file(path);
        }
        cache
    }

    /// 缓存文件的路径（用于日志）。
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// 查询缓存；过期或不存在时返回 `None`。
    pub fn lookup(&self, name: &str, qtype: u16) -> Option<CachedAnswer> {
        self.lookup_at(name, qtype, now_unix())
    }

    /// 记录服务端应答中的地址。`qtype` 只接受 A/AAAA。
    pub fn store(&self, name: &str, qtype: u16, records: &[AnswerRecord]) {
        self.store_at(name, qtype, records, now_unix());
    }

    /// 返回当前缓存中解析到该地址的所有域名（去重）。
    ///
    /// 抓包过滤用它把目的 IP 反查成域名；只有 `dns.mode = "server"` 且
    /// 地址仍在有效期内时才有结果。
    pub fn domains_for(&self, address: IpAddr) -> Vec<String> {
        let now = now_unix();
        let entries = self.entries_read();
        let mut domains: Vec<String> = Vec::new();
        for ((name, _), entry) in entries.iter() {
            if entry.expires_at > now
                && entry.addresses.contains(&address)
                && !domains.contains(name)
            {
                domains.push(name.clone());
            }
        }
        domains
    }

    /// 删除所有域名满足 `predicate` 的条目。
    ///
    /// 启动时用它清除与 `route.exclude_domains` 冲突的服务端缓存，
    /// 保证直连域名始终使用本地解析结果。
    pub fn remove_matching(&self, mut predicate: impl FnMut(&str) -> bool) {
        let mut entries = self.entries_write();
        let before = entries.len();
        entries.retain(|(name, _), _| !predicate(name));
        let removed = before != entries.len();
        drop(entries);
        if removed {
            self.dirty.store(true, Ordering::Release);
        }
    }

    /// 把未过期的缓存原子写入文件；没有变化或未配置路径时直接返回。
    pub async fn flush(&self) -> Result<()> {
        let Some(path) = self.path.clone() else {
            return Ok(());
        };
        if !self.dirty.swap(false, Ordering::AcqRel) {
            return Ok(());
        }

        let now = now_unix();
        let file = CacheFile {
            version: CACHE_VERSION,
            server: self.server.clone().unwrap_or_default(),
            entries: self
                .entries_read()
                .iter()
                .filter(|(_, entry)| entry.expires_at > now)
                .map(|((name, qtype), entry)| FileEntry {
                    name: name.clone(),
                    record_type: record_type_name(*qtype).to_owned(),
                    addresses: entry.addresses.iter().map(ToString::to_string).collect(),
                    expires_at: entry.expires_at,
                })
                .collect(),
        };
        let text = match toml::to_string(&file) {
            Ok(text) => text,
            Err(error) => {
                self.dirty.store(true, Ordering::Release);
                return Err(error).context("failed to encode dns cache");
            }
        };
        if let Err(error) = write_atomic(&path, text.as_bytes()).await {
            self.dirty.store(true, Ordering::Release);
            return Err(error);
        }
        debug!(path = %path.display(), entries = file.entries.len(), "DNS 缓存已写入");
        Ok(())
    }

    fn lookup_at(&self, name: &str, qtype: u16, now: u64) -> Option<CachedAnswer> {
        if !matches!(qtype, DNS_TYPE_A | DNS_TYPE_AAAA) {
            return None;
        }
        let key = (normalize_name(name), qtype);
        let entries = self.entries_read();
        let entry = entries.get(&key)?;
        if entry.expires_at <= now {
            return None;
        }
        Some(CachedAnswer {
            addresses: entry.addresses.clone(),
            ttl: (entry.expires_at - now).min(u64::from(u32::MAX)) as u32,
        })
    }

    fn store_at(&self, name: &str, qtype: u16, records: &[AnswerRecord], now: u64) {
        if !matches!(qtype, DNS_TYPE_A | DNS_TYPE_AAAA) {
            return;
        }

        let mut addresses: Vec<IpAddr> = Vec::new();
        let mut ttl: Option<u32> = None;
        for record in records {
            if !address_matches_type(record.address, qtype) {
                continue;
            }
            // TTL 为 0 表示不应缓存；有任一地址不可缓存时整条记录都不缓存。
            ttl = Some(ttl.map_or(record.ttl, |current| current.min(record.ttl)));
            if !addresses.contains(&record.address) {
                addresses.push(record.address);
            }
        }
        let Some(ttl) = ttl else {
            return;
        };
        if addresses.is_empty() || ttl == 0 {
            return;
        }

        let ttl = ttl.min(MAX_TTL);
        let key = (normalize_name(name), qtype);
        let mut entries = self.entries_write();
        ensure_capacity(&mut entries, now);
        entries.insert(
            key,
            MemoryEntry {
                addresses,
                expires_at: now.saturating_add(u64::from(ttl)),
            },
        );
        drop(entries);
        self.dirty.store(true, Ordering::Release);
    }

    fn read_file(&self, path: &Path) {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => {
                warn!(path = %path.display(), %error, "读取 DNS 缓存失败，将从空缓存开始");
                return;
            }
        };
        let file: CacheFile = match toml::from_str(&text) {
            Ok(file) => file,
            Err(error) => {
                warn!(path = %path.display(), %error, "解析 DNS 缓存失败，将从空缓存开始");
                return;
            }
        };
        if file.version != CACHE_VERSION {
            warn!(
                path = %path.display(),
                version = file.version,
                expected = CACHE_VERSION,
                "DNS 缓存版本不匹配，将从空缓存开始"
            );
            return;
        }
        if let Some(expected) = &self.server {
            if file.server != *expected {
                warn!(
                    path = %path.display(),
                    cached = %file.server,
                    current = %expected,
                    "DNS 缓存来自其他服务端，已丢弃旧条目"
                );
                self.dirty.store(true, Ordering::Release);
                return;
            }
        }

        let now = now_unix();
        let mut entries = self.entries_write();
        for entry in file.entries {
            let Some(qtype) = record_type_value(&entry.record_type) else {
                continue;
            };
            if entry.expires_at <= now {
                continue;
            }
            let addresses: Vec<IpAddr> = entry
                .addresses
                .iter()
                .filter_map(|address| address.parse().ok())
                .filter(|address| address_matches_type(*address, qtype))
                .collect();
            if addresses.is_empty() {
                continue;
            }
            let key = (normalize_name(&entry.name), qtype);
            ensure_capacity(&mut entries, now);
            entries.insert(
                key,
                MemoryEntry {
                    addresses,
                    expires_at: entry.expires_at,
                },
            );
        }
        debug!(path = %path.display(), entries = entries.len(), "DNS 缓存已加载");
    }

    fn entries_read(&self) -> RwLockReadGuard<'_, HashMap<(String, u16), MemoryEntry>> {
        self.entries
            .read()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn entries_write(&self) -> RwLockWriteGuard<'_, HashMap<(String, u16), MemoryEntry>> {
        self.entries
            .write()
            .unwrap_or_else(|error| error.into_inner())
    }
}

impl Default for DnsCache {
    fn default() -> Self {
        Self::disabled()
    }
}

/// 规范化域名：小写并去掉末尾的点。
fn normalize_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

fn address_matches_type(address: IpAddr, qtype: u16) -> bool {
    match qtype {
        DNS_TYPE_A => address.is_ipv4(),
        DNS_TYPE_AAAA => address.is_ipv6(),
        _ => false,
    }
}

fn record_type_name(qtype: u16) -> &'static str {
    match qtype {
        DNS_TYPE_AAAA => "AAAA",
        _ => "A",
    }
}

fn record_type_value(record_type: &str) -> Option<u16> {
    match record_type.to_ascii_uppercase().as_str() {
        "A" => Some(DNS_TYPE_A),
        "AAAA" => Some(DNS_TYPE_AAAA),
        _ => None,
    }
}

/// 超出容量时先删除过期条目，再淘汰最早过期的条目。
fn ensure_capacity(entries: &mut HashMap<(String, u16), MemoryEntry>, now: u64) {
    if entries.len() < MAX_ENTRIES {
        return;
    }
    entries.retain(|_, entry| entry.expires_at > now);
    while entries.len() >= MAX_ENTRIES {
        let oldest = entries
            .iter()
            .min_by_key(|(_, entry)| entry.expires_at)
            .map(|(key, _)| key.clone());
        match oldest {
            Some(key) => {
                entries.remove(&key);
            }
            None => break,
        }
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// 缺省缓存路径：优先使用系统缓存目录，无法确定时退回临时目录。
pub fn default_cache_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(directory) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(directory).join("loach").join("dns.toml");
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Some(directory) = std::env::var_os("XDG_CACHE_HOME") {
            if !directory.is_empty() {
                return PathBuf::from(directory).join("loach").join("dns.toml");
            }
        }
        if let Some(home) = std::env::var_os("HOME") {
            if !home.is_empty() {
                return PathBuf::from(home)
                    .join(".cache")
                    .join("loach")
                    .join("dns.toml");
            }
        }
    }
    std::env::temp_dir().join("loach").join("dns.toml")
}

/// 在 `/etc/passwd` 内容中查找用户的家目录。
fn home_from_passwd(passwd: &str, user: &str) -> Option<String> {
    for line in passwd.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() >= 6 && fields[0] == user {
            return Some(fields[5].to_owned());
        }
    }
    None
}

/// 返回通过 sudo 启动时原始登录用户的默认缓存文件路径。
///
/// sudo 通常会把 `HOME` 重置为 root 的家目录，导致旧版本留在原用户家目录
/// 下的缓存文件不会被当前默认路径清理；启动时一并删除。
pub fn sudo_user_cache_path() -> Option<PathBuf> {
    let user = std::env::var("SUDO_USER").ok()?;
    if user.is_empty() || user == "root" {
        return None;
    }
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    let home = home_from_passwd(&passwd, &user)?;
    Some(
        PathBuf::from(home)
            .join(".cache")
            .join("loach")
            .join("dns.toml"),
    )
}

/// 删除磁盘上的 DNS 缓存文件（不存在时忽略）。
///
/// 启动时用它丢弃上次运行留下的解析结果：即使服务端未变，服务端/上游的
/// 解析结果也可能已经变化，或旧文件本身受到污染；本次会话的缓存会在后续
/// 查询中重新建立。
pub fn remove_cache_file(path: &Path) {
    match std::fs::remove_file(path) {
        Ok(()) => debug!(path = %path.display(), "已清除旧的 DNS 缓存文件"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => warn!(path = %path.display(), %error, "删除 DNS 缓存文件失败"),
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct CacheFile {
    version: u32,
    /// 生成缓存的 loach-server 标识；旧版本文件没有该字段。
    #[serde(default)]
    server: String,
    #[serde(default)]
    entries: Vec<FileEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct FileEntry {
    name: String,
    #[serde(rename = "type")]
    record_type: String,
    addresses: Vec<String>,
    expires_at: u64,
}

async fn write_atomic(path: &Path, contents: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("failed to create `{}`", parent.display()))?;
        }
    }

    let mut file_name = path
        .file_name()
        .map(|name| name.to_os_string())
        .unwrap_or_default();
    file_name.push(format!(".tmp.{}", std::process::id()));
    let temporary = path.with_file_name(file_name);

    tokio::fs::write(&temporary, contents)
        .await
        .with_context(|| format!("failed to write `{}`", temporary.display()))?;

    // Windows 的 rename 不能覆盖已存在的目标文件。
    #[cfg(target_os = "windows")]
    let _ = tokio::fs::remove_file(path).await;

    match tokio::fs::rename(&temporary, path).await {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = tokio::fs::remove_file(&temporary).await;
            Err(error).with_context(|| format!("failed to replace `{}`", path.display()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(address: &str, ttl: u32) -> AnswerRecord {
        AnswerRecord {
            address: address.parse().unwrap(),
            ttl,
        }
    }

    #[test]
    fn stores_and_returns_addresses_with_remaining_ttl() {
        let cache = DnsCache::disabled();
        cache.store_at(
            "Example.COM.",
            DNS_TYPE_A,
            &[record("1.2.3.4", 120), record("5.6.7.8", 120)],
            1_000,
        );

        let hit = cache.lookup_at("example.com", DNS_TYPE_A, 1_030).unwrap();
        assert_eq!(
            hit.addresses,
            vec![
                "1.2.3.4".parse::<IpAddr>().unwrap(),
                "5.6.7.8".parse::<IpAddr>().unwrap(),
            ]
        );
        assert_eq!(hit.ttl, 90);
        assert!(
            cache
                .lookup_at("example.com", DNS_TYPE_AAAA, 1_030)
                .is_none()
        );
        assert!(
            cache
                .lookup_at("other.example", DNS_TYPE_A, 1_030)
                .is_none()
        );
    }

    #[test]
    fn expires_entries() {
        let cache = DnsCache::disabled();
        cache.store_at("example.com", DNS_TYPE_A, &[record("1.2.3.4", 60)], 1_000);

        assert!(cache.lookup_at("example.com", DNS_TYPE_A, 1_059).is_some());
        assert!(cache.lookup_at("example.com", DNS_TYPE_A, 1_060).is_none());
    }

    #[test]
    fn ignores_zero_ttl_and_mismatched_family() {
        let cache = DnsCache::disabled();
        cache.store_at("zero.example", DNS_TYPE_A, &[record("1.2.3.4", 0)], 1_000);
        assert!(cache.lookup_at("zero.example", DNS_TYPE_A, 1_000).is_none());

        // A 查询只缓存 IPv4，AAAA 记录会被忽略。
        cache.store_at(
            "mixed.example",
            DNS_TYPE_A,
            &[record("2001:db8::1", 120)],
            1_000,
        );
        assert!(
            cache
                .lookup_at("mixed.example", DNS_TYPE_A, 1_000)
                .is_none()
        );
    }

    #[test]
    fn caps_large_ttl() {
        let cache = DnsCache::disabled();
        cache.store_at(
            "long.example",
            DNS_TYPE_A,
            &[record("1.2.3.4", u32::MAX)],
            1_000,
        );
        let hit = cache.lookup_at("long.example", DNS_TYPE_A, 1_000).unwrap();
        assert_eq!(hit.ttl, MAX_TTL);
    }

    #[test]
    fn uses_minimum_record_ttl() {
        let cache = DnsCache::disabled();
        cache.store_at(
            "example.com",
            DNS_TYPE_A,
            &[record("1.2.3.4", 300), record("5.6.7.8", 60)],
            1_000,
        );
        let hit = cache.lookup_at("example.com", DNS_TYPE_A, 1_000).unwrap();
        assert_eq!(hit.ttl, 60);
    }

    #[test]
    fn reverse_looks_up_domains_by_address() {
        let cache = DnsCache::disabled();
        cache.store("example.com", DNS_TYPE_A, &[record("1.2.3.4", 60)]);
        cache.store("other.example", DNS_TYPE_A, &[record("1.2.3.4", 60)]);

        let mut domains = cache.domains_for("1.2.3.4".parse().unwrap());
        domains.sort();
        assert_eq!(domains, ["example.com", "other.example"]);
        assert!(cache.domains_for("5.6.7.8".parse().unwrap()).is_empty());
    }

    #[test]
    fn removes_matching_entries() {
        let cache = DnsCache::disabled();
        cache.store_at(
            "direct.example",
            DNS_TYPE_A,
            &[record("1.2.3.4", 60)],
            1_000,
        );
        cache.store_at("proxy.example", DNS_TYPE_A, &[record("5.6.7.8", 60)], 1_000);

        cache.remove_matching(|name| name == "direct.example");

        assert!(
            cache
                .lookup_at("direct.example", DNS_TYPE_A, 1_000)
                .is_none()
        );
        assert!(
            cache
                .lookup_at("proxy.example", DNS_TYPE_A, 1_000)
                .is_some()
        );
    }

    #[test]
    fn evicts_oldest_entries_when_full() {
        let cache = DnsCache::disabled();
        for index in 0..MAX_ENTRIES {
            cache.store_at(
                &format!("host{index}.example"),
                DNS_TYPE_A,
                &[record("1.2.3.4", 60 + index as u32)],
                1_000,
            );
        }
        assert_eq!(cache.entries_read().len(), MAX_ENTRIES);

        cache.store_at("new.example", DNS_TYPE_A, &[record("9.9.9.9", 60)], 1_000);
        let entries = cache.entries_read();
        assert_eq!(entries.len(), MAX_ENTRIES);
        assert!(!entries.contains_key(&("host0.example".to_owned(), DNS_TYPE_A)));
        assert!(entries.contains_key(&("new.example".to_owned(), DNS_TYPE_A)));
    }

    #[tokio::test]
    async fn persists_and_reloads() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("nested").join("dns.toml");

        let cache = DnsCache::load(Some(path.clone()));
        cache.store("www.example.com", DNS_TYPE_A, &[record("1.2.3.4", 300)]);
        cache.flush().await.unwrap();

        let reloaded = DnsCache::load(Some(path));
        let hit = reloaded.lookup("www.example.com", DNS_TYPE_A).unwrap();
        assert_eq!(hit.addresses, vec!["1.2.3.4".parse::<IpAddr>().unwrap()]);
        assert!(hit.ttl <= 300 && hit.ttl > 0);
    }

    #[tokio::test]
    async fn drops_expired_entries_when_loading() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("dns.toml");
        let file = CacheFile {
            version: CACHE_VERSION,
            server: String::new(),
            entries: vec![
                FileEntry {
                    name: "expired.example".to_owned(),
                    record_type: "A".to_owned(),
                    addresses: vec!["1.2.3.4".to_owned()],
                    expires_at: 1,
                },
                FileEntry {
                    name: "live.example".to_owned(),
                    record_type: "A".to_owned(),
                    addresses: vec!["5.6.7.8".to_owned()],
                    expires_at: now_unix() + 300,
                },
            ],
        };
        std::fs::write(&path, toml::to_string(&file).unwrap()).unwrap();

        let cache = DnsCache::load(Some(path));
        assert!(cache.lookup("expired.example", DNS_TYPE_A).is_none());
        assert!(cache.lookup("live.example", DNS_TYPE_A).is_some());
    }

    #[test]
    fn ignores_corrupt_or_mismatched_files() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("dns.toml");

        std::fs::write(&path, "this is not toml").unwrap();
        assert!(
            DnsCache::load(Some(path.clone()))
                .lookup("example.com", DNS_TYPE_A)
                .is_none()
        );

        std::fs::write(
            &path,
            toml::to_string(&CacheFile {
                version: CACHE_VERSION + 1,
                server: String::new(),
                entries: vec![FileEntry {
                    name: "example.com".to_owned(),
                    record_type: "A".to_owned(),
                    addresses: vec!["1.2.3.4".to_owned()],
                    expires_at: now_unix() + 300,
                }],
            })
            .unwrap(),
        )
        .unwrap();
        assert!(
            DnsCache::load(Some(path))
                .lookup("example.com", DNS_TYPE_A)
                .is_none()
        );
    }

    #[tokio::test]
    async fn discards_entries_when_server_changes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("dns.toml");
        {
            let cache = DnsCache::load_for_server(Some(path.clone()), "server-a:8443");
            cache.store("www.example.com", DNS_TYPE_A, &[record("1.2.3.4", 300)]);
            cache.flush().await.unwrap();
        }
        let same = DnsCache::load_for_server(Some(path.clone()), "server-a:8443");
        assert!(same.lookup("www.example.com", DNS_TYPE_A).is_some());
        let other = DnsCache::load_for_server(Some(path), "server-b:8443");
        assert!(other.lookup("www.example.com", DNS_TYPE_A).is_none());
    }

    #[test]
    fn remove_cache_file_deletes_existing_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("dns.toml");
        let file = CacheFile {
            version: CACHE_VERSION,
            server: "server-a:8443".to_owned(),
            entries: vec![FileEntry {
                name: "example.com".to_owned(),
                record_type: "A".to_owned(),
                addresses: vec!["1.2.3.4".to_owned()],
                expires_at: now_unix() + 300,
            }],
        };
        std::fs::write(&path, toml::to_string(&file).unwrap()).unwrap();
        remove_cache_file(&path);
        assert!(!path.exists());
        // 文件不存在时不报错。
        remove_cache_file(&path);
    }

    #[test]
    fn parses_home_from_passwd() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\nlxh:x:1000:1000:,,,:/home/lxh:/bin/bash\n";
        assert_eq!(
            home_from_passwd(passwd, "lxh").as_deref(),
            Some("/home/lxh")
        );
        assert_eq!(home_from_passwd(passwd, "root").as_deref(), Some("/root"));
        assert!(home_from_passwd(passwd, "nobody").is_none());
    }

    #[test]
    fn default_path_is_under_cache_directory() {
        let path = default_cache_path();
        assert!(path.ends_with("loach/dns.toml"));
    }
}
