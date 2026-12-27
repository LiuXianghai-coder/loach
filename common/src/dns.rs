//! 系统 DNS 配置解析。
//!
//! 客户端用它判断哪些 DNS 服务器需要绕过 TUN；服务端用它选择
//! 替客户端解析 DNS 时使用的上游服务器。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Deserializer};

/// DNS 报文头长度。
const HEADER_LEN: usize = 12;
/// DNS 记录类型：A / AAAA。
const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
/// IN 记录类。
const CLASS_IN: u16 = 1;

/// 常见的 DNS 配置文件；systemd-resolved 的上游服务器单独记录在其中。
const DNS_CONFIG_PATHS: &[&str] = &[
    "/etc/resolv.conf",
    "/run/systemd/resolve/resolv.conf",
    "/run/resolvconf/resolv.conf",
];

/// 解析 `resolv.conf` 中的 `nameserver` 地址。
pub fn parse_nameservers(text: &str) -> Vec<IpAddr> {
    let mut servers: Vec<IpAddr> = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() != Some("nameserver") {
            continue;
        }
        let Some(value) = parts.next() else {
            continue;
        };
        // IPv6 链路本地地址可能带有 `%interface` 后缀。
        let value = value.split('%').next().unwrap_or(value);
        if let Ok(addr) = value.parse::<IpAddr>() {
            if !servers.contains(&addr) {
                servers.push(addr);
            }
        }
    }
    servers
}

/// 解析单个上游 DNS 地址：`ip`、`ip:port` 或 `[ipv6]:port`。
pub fn parse_upstream(value: &str) -> Result<SocketAddr> {
    if let Ok(addr) = value.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let ip: IpAddr = value
        .parse()
        .with_context(|| format!("invalid dns.upstream `{value}`"))?;
    Ok(SocketAddr::new(ip, 53))
}

/// 解析上游 DNS 地址列表并去重，保持原有顺序。
///
/// 空列表视为配置错误，避免客户端/服务端在无上游时静默失败。
pub fn parse_upstreams(values: &[String]) -> Result<Vec<SocketAddr>> {
    if values.is_empty() {
        bail!("dns.upstream must contain at least one address");
    }
    let mut result: Vec<SocketAddr> = Vec::new();
    for value in values {
        let addr = parse_upstream(value)?;
        if !result.contains(&addr) {
            result.push(addr);
        }
    }
    Ok(result)
}

/// 反序列化 DNS 上游配置：兼容单个字符串和字符串数组两种写法。
///
/// 服务端 `[dns] upstream` 与客户端 `[dns] local_upstream` 共用该格式。
pub fn deserialize_upstream_list<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }

    let spec = OneOrMany::deserialize(deserializer)?;
    Ok(Some(match spec {
        OneOrMany::One(value) => vec![value],
        OneOrMany::Many(values) => values,
    }))
}

/// 读取系统中配置的 DNS 服务器地址（去重、保持顺序）。
pub fn system_nameservers() -> Vec<IpAddr> {
    let mut servers: Vec<IpAddr> = Vec::new();
    for path in DNS_CONFIG_PATHS {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        for addr in parse_nameservers(&text) {
            if !servers.contains(&addr) {
                servers.push(addr);
            }
        }
    }
    servers
}

/// 读取 DNS 报文第一个问题的域名（点分形式）。
///
/// 只用于日志排查：标签按 lossy UTF-8 解码，报文非法时返回 `None`。
pub fn question_name(message: &[u8]) -> Option<String> {
    if message.len() < HEADER_LEN {
        return None;
    }
    if u16::from_be_bytes([message[4], message[5]]) == 0 {
        return None;
    }

    let mut offset = HEADER_LEN;
    let mut labels: Vec<String> = Vec::new();
    loop {
        let length = usize::from(*message.get(offset)?);
        offset += 1;
        if length == 0 {
            break;
        }
        // 问题名不应使用压缩指针。
        if length & 0xc0 != 0 {
            return None;
        }
        let label = message.get(offset..offset + length)?;
        labels.push(String::from_utf8_lossy(label).into_owned());
        offset += length;
        if labels.len() > 127 {
            return None;
        }
    }

    Some(if labels.is_empty() {
        ".".to_owned()
    } else {
        labels.join(".")
    })
}

/// DNS 应答中的一条 A / AAAA 地址记录。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnswerRecord {
    pub address: IpAddr,
    /// 记录自身的 TTL（秒）。
    pub ttl: u32,
}

/// 提取 DNS 响应中的 A / AAAA 地址，用于日志核对解析结果。
pub fn answer_addresses(message: &[u8]) -> Vec<IpAddr> {
    answer_records(message)
        .into_iter()
        .map(|record| record.address)
        .collect()
}

/// 提取 DNS 响应中的 A / AAAA 记录及其 TTL。
///
/// 只保留 QCLASS=IN 的记录；CNAME 等非地址记录会被跳过，但答案区中
/// 随 CNAME 一起返回的 A/AAAA 仍会被提取。
pub fn answer_records(message: &[u8]) -> Vec<AnswerRecord> {
    let mut records = Vec::new();
    if message.len() < HEADER_LEN {
        return records;
    }
    let questions = u16::from_be_bytes([message[4], message[5]]);
    let answers = u16::from_be_bytes([message[6], message[7]]);

    let mut offset = HEADER_LEN;
    for _ in 0..questions {
        offset = match skip_name(message, offset) {
            Some(end) => end,
            None => return records,
        };
        offset = match offset.checked_add(4) {
            Some(end) if end <= message.len() => end,
            _ => return records,
        };
    }

    for _ in 0..answers {
        offset = match skip_name(message, offset) {
            Some(end) => end,
            None => break,
        };
        // TYPE(2) CLASS(2) TTL(4) RDLENGTH(2)
        let Some(header) = message.get(offset..offset + 10) else {
            break;
        };
        let record_type = u16::from_be_bytes([header[0], header[1]]);
        let record_class = u16::from_be_bytes([header[2], header[3]]);
        let ttl = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        let rdata_len = usize::from(u16::from_be_bytes([header[8], header[9]]));
        offset += 10;
        let Some(rdata) = message.get(offset..offset.saturating_add(rdata_len)) else {
            break;
        };
        if record_class == CLASS_IN {
            match (record_type, rdata_len) {
                (TYPE_A, 4) => records.push(AnswerRecord {
                    address: IpAddr::V4(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3])),
                    ttl,
                }),
                (TYPE_AAAA, 16) => {
                    let octets: [u8; 16] = rdata.try_into().expect("length checked");
                    records.push(AnswerRecord {
                        address: IpAddr::V6(Ipv6Addr::from(octets)),
                        ttl,
                    });
                }
                _ => {}
            }
        }
        offset += rdata_len;
    }

    records
}

/// 跳过一个（可能使用压缩指针的）DNS 名称，返回其后的偏移。
fn skip_name(message: &[u8], mut offset: usize) -> Option<usize> {
    loop {
        let length = *message.get(offset)?;
        match length & 0xc0 {
            // 压缩指针固定占 2 字节。
            0xc0 => {
                message.get(offset + 1)?;
                return Some(offset + 2);
            }
            0x00 if length == 0 => return Some(offset + 1),
            0x00 => {
                offset += 1 + usize::from(length);
                if offset > message.len() {
                    return None;
                }
            }
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_upstream_forms() {
        assert_eq!(
            parse_upstream("1.1.1.1").unwrap(),
            SocketAddr::from(([1, 1, 1, 1], 53))
        );
        assert_eq!(
            parse_upstream("1.1.1.1:5353").unwrap(),
            SocketAddr::from(([1, 1, 1, 1], 5353))
        );
        assert_eq!(
            parse_upstream("[::1]:53").unwrap(),
            SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 53))
        );
        assert!(parse_upstream("not-an-ip").is_err());
    }

    #[test]
    fn parses_and_deduplicates_upstream_list() {
        let values = vec![
            "1.1.1.1".to_owned(),
            "8.8.8.8:5353".to_owned(),
            "1.1.1.1:53".to_owned(),
        ];
        assert_eq!(
            parse_upstreams(&values).unwrap(),
            vec![
                SocketAddr::from(([1, 1, 1, 1], 53)),
                SocketAddr::from(([8, 8, 8, 8], 5353)),
            ]
        );
        assert!(parse_upstreams(&[]).is_err());
        assert!(parse_upstreams(&["bad".to_owned()]).is_err());
    }

    #[test]
    fn deserializes_upstream_string_or_list() {
        #[derive(Deserialize)]
        struct Config {
            #[serde(default, deserialize_with = "deserialize_upstream_list")]
            upstream: Option<Vec<String>>,
        }
        let single: Config = toml::from_str("upstream = \"1.1.1.1\"").unwrap();
        assert_eq!(single.upstream, Some(vec!["1.1.1.1".to_owned()]));
        let list: Config = toml::from_str("upstream = [\"1.1.1.1\", \"8.8.8.8\"]").unwrap();
        assert_eq!(
            list.upstream,
            Some(vec!["1.1.1.1".to_owned(), "8.8.8.8".to_owned()])
        );
        let absent: Config = toml::from_str("").unwrap();
        assert_eq!(absent.upstream, None);
    }

    #[test]
    fn parses_nameservers_from_resolv_conf() {
        let text = "\
# generated file
nameserver 192.168.0.3
nameserver 127.0.0.53
nameserver fe80::1%3
search example.com
domain example.com
";
        let expected: Vec<IpAddr> = vec![
            "192.168.0.3".parse().unwrap(),
            "127.0.0.53".parse().unwrap(),
            "fe80::1".parse().unwrap(),
        ];
        assert_eq!(parse_nameservers(text), expected);
        assert!(parse_nameservers("nameserver\nnameserver not-an-ip\n").is_empty());
    }

    /// 构造包含问题区、A 与 AAAA 答案的响应，答案名使用压缩指针。
    fn sample_response() -> Vec<u8> {
        let mut message = vec![
            0x12, 0x34, // ID
            0x81, 0x80, // flags: QR + RD + RA
            0x00, 0x01, // QDCOUNT
            0x00, 0x02, // ANCOUNT
            0x00, 0x00, // NSCOUNT
            0x00, 0x00, // ARCOUNT
        ];
        for label in ["www", "google", "com"] {
            message.push(label.len() as u8);
            message.extend_from_slice(label.as_bytes());
        }
        message.push(0);
        message.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A IN

        message.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
        message.extend_from_slice(&[0x00, 0x00, 0x00, 0x3c, 0x00, 0x04]); // TTL 60, 4 bytes
        message.extend_from_slice(&[142, 251, 1, 2]);

        message.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01]);
        message.extend_from_slice(&[0x00, 0x00, 0x00, 0x3c, 0x00, 0x10]); // TTL 60, 16 bytes
        message.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        message
    }

    #[test]
    fn reads_question_name() {
        assert_eq!(
            question_name(&sample_response()).as_deref(),
            Some("www.google.com")
        );
        assert_eq!(question_name(&[]), None);

        // QDCOUNT 为 1，但问题区被截断。
        let mut truncated = vec![0u8; HEADER_LEN];
        truncated[5] = 1;
        assert_eq!(question_name(&truncated), None);
    }

    #[test]
    fn extracts_answer_addresses() {
        assert_eq!(
            answer_addresses(&sample_response()),
            vec![
                "142.251.1.2".parse::<IpAddr>().unwrap(),
                "2001:db8::1".parse::<IpAddr>().unwrap(),
            ]
        );
        assert!(answer_addresses(&[]).is_empty());

        // 只有头部、没有任何问题与答案。
        let mut empty = vec![0u8; HEADER_LEN];
        empty[5] = 1;
        empty[7] = 1;
        assert!(answer_addresses(&empty).is_empty());
    }

    #[test]
    fn extracts_answer_records_with_ttl() {
        let records = answer_records(&sample_response());
        assert_eq!(
            records,
            vec![
                AnswerRecord {
                    address: "142.251.1.2".parse().unwrap(),
                    ttl: 60,
                },
                AnswerRecord {
                    address: "2001:db8::1".parse().unwrap(),
                    ttl: 60,
                },
            ]
        );
        assert!(answer_records(&[]).is_empty());
    }

    #[test]
    fn ignores_non_in_address_records() {
        let mut message = sample_response();
        // 第一条答案的 CLASS 从 IN(1) 改为 CH(3)：类型仍是 A，但不应被采纳。
        let mut offset = skip_name(&message, HEADER_LEN).unwrap() + 4;
        offset = skip_name(&message, offset).unwrap();
        message[offset + 2..offset + 4].copy_from_slice(&3u16.to_be_bytes());
        let records = answer_records(&message);
        assert_eq!(
            records,
            vec![AnswerRecord {
                address: "2001:db8::1".parse().unwrap(),
                ttl: 60,
            }]
        );
    }

    #[test]
    fn rejects_invalid_name_encoding() {
        let mut message = vec![0u8; HEADER_LEN];
        message[5] = 1; // QDCOUNT = 1
        message.push(0x40); // 保留的标签类型
        assert_eq!(question_name(&message), None);
        assert!(answer_addresses(&message).is_empty());
    }
}
