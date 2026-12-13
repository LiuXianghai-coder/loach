//! `route.exclude_domains` 的域名匹配。
//!
//! 支持两种写法：
//!
//! - `example.com`：只匹配完全相同的域名；
//! - `*.example.com`：匹配 `example.com` 的任意子域名（至少多一级标签），
//!   不匹配 `example.com` 本身。
//!
//! 匹配不区分大小写，并忽略末尾的点。`*` 只允许出现在最前面的 `*.` 前缀，
//! 其他位置的 `*` 会被拒绝，避免写出难以预期的模式。

use anyhow::{Result, bail};

/// 一组互不重复的域名模式。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DomainPatterns {
    patterns: Vec<DomainPattern>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DomainPattern {
    /// 规范化后的域名（小写、无末尾点、已去掉 `*.` 前缀）。
    domain: String,
    /// 是否匹配子域名。
    wildcard: bool,
}

impl DomainPatterns {
    /// 解析并校验配置中的域名列表。
    pub(crate) fn parse(values: &[String]) -> Result<Self> {
        let mut patterns: Vec<DomainPattern> = Vec::new();
        for value in values {
            let pattern = DomainPattern::parse(value)?;
            if !patterns.contains(&pattern) {
                patterns.push(pattern);
            }
        }
        Ok(Self { patterns })
    }

    /// 是否没有配置任何模式。
    pub(crate) fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// 判断一个 DNS 名称/HTTP Host 是否命中任一模式。
    pub(crate) fn matches(&self, name: &str) -> bool {
        let name = normalize_name(name);
        self.patterns.iter().any(|pattern| pattern.matches(&name))
    }
}

impl DomainPattern {
    fn parse(value: &str) -> Result<Self> {
        let value = value.trim();
        let (wildcard, domain) = match value.strip_prefix("*.") {
            Some(domain) => (true, domain),
            None => (false, value),
        };
        if domain.contains('*') {
            bail!("domain `{value}` only supports a leading `*.` wildcard");
        }
        let domain = normalize_name(domain);
        if domain.is_empty() {
            bail!("domain `{value}` must not be empty");
        }
        if domain.len() > 253 {
            bail!("domain `{value}` is longer than 253 characters");
        }
        for label in domain.split('.') {
            if label.is_empty() || label.len() > 63 {
                bail!("domain `{value}` contains an invalid label");
            }
            if !label.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '-' | '_')
            }) {
                bail!("domain `{value}` contains an invalid character");
            }
        }
        Ok(Self { domain, wildcard })
    }

    fn matches(&self, name: &str) -> bool {
        if self.wildcard {
            name.len() > self.domain.len() + 1
                && name.ends_with(&self.domain)
                && name.as_bytes()[name.len() - self.domain.len() - 1] == b'.'
        } else {
            name == self.domain
        }
    }
}

/// DNS 名称规范化：小写并去掉末尾的点。
fn normalize_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn patterns(values: &[&str]) -> DomainPatterns {
        DomainPatterns::parse(
            &values
                .iter()
                .map(|value| (*value).to_owned())
                .collect::<Vec<_>>(),
        )
        .unwrap()
    }

    #[test]
    fn exact_patterns_only_match_the_same_name() {
        let set = patterns(&["Example.COM."]);
        assert!(set.matches("example.com"));
        assert!(set.matches("EXAMPLE.COM."));
        assert!(!set.matches("www.example.com"));
        assert!(!set.matches("badexample.com"));
        assert!(!set.matches("example.com.evil.com"));
    }

    #[test]
    fn wildcard_patterns_match_subdomains_but_not_the_apex() {
        let set = patterns(&["*.example.com"]);
        assert!(set.matches("www.example.com"));
        assert!(set.matches("a.b.example.com"));
        assert!(set.matches("WWW.Example.COM."));
        assert!(!set.matches("example.com"));
        assert!(!set.matches("badexample.com"));
        assert!(!set.matches("example.com.evil.com"));
        assert!(!set.matches("com"));
    }

    #[test]
    fn combines_exact_and_wildcard_patterns() {
        let set = patterns(&["example.com", "*.corp.internal"]);
        assert!(set.matches("example.com"));
        assert!(!set.matches("www.example.com"));
        assert!(set.matches("api.corp.internal"));
        assert!(!set.matches("corp.internal"));
    }

    #[test]
    fn deduplicates_patterns() {
        let set = patterns(&["Example.COM.", "example.com", "*.corp.internal"]);
        assert_eq!(set.patterns.len(), 2);
    }

    #[test]
    fn rejects_invalid_patterns() {
        for value in [
            "",
            " ",
            "*.",
            "*",
            "foo.*.com",
            "foo*bar.com",
            "bad domain.com",
            "a..b",
            "foo/bar",
            "例子.com",
        ] {
            let values = vec![value.to_owned()];
            assert!(
                DomainPatterns::parse(&values).is_err(),
                "`{value}` should be rejected"
            );
        }

        let long_label = "a".repeat(64);
        let values = vec![format!("{long_label}.com")];
        assert!(DomainPatterns::parse(&values).is_err());
    }
}
