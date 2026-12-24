//! Target URL normalization, domain parsing, and structural validation.

use crate::json::{json_obj, json_str, JsonValue};

#[derive(Debug, Clone, PartialEq)]
pub struct NormalizedTarget {
    pub valid: bool,
    pub raw_input: String,
    pub normalized_url: String,
    pub scheme: String,
    pub hostname: String,
    pub domain: String,
    pub port: Option<u16>,
    pub path: String,
    pub is_ip_literal: bool,
    pub error: Option<String>,
}

impl NormalizedTarget {
    pub fn err(raw: &str, msg: &str) -> Self {
        Self {
            valid: false,
            raw_input: raw.to_string(),
            normalized_url: String::new(),
            scheme: String::new(),
            hostname: String::new(),
            domain: String::new(),
            port: None,
            path: "/".to_string(),
            is_ip_literal: false,
            error: Some(msg.to_string()),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        json_obj(vec![
            ("valid", JsonValue::Bool(self.valid)),
            ("rawInput", json_str(&self.raw_input)),
            ("normalizedUrl", json_str(&self.normalized_url)),
            ("scheme", json_str(&self.scheme)),
            ("hostname", json_str(&self.hostname)),
            ("domain", json_str(&self.domain)),
            (
                "port",
                self.port
                    .map(|p| JsonValue::Number(p as f64))
                    .unwrap_or(JsonValue::Null),
            ),
            ("path", json_str(&self.path)),
            ("isIpLiteral", JsonValue::Bool(self.is_ip_literal)),
            (
                "error",
                self.error
                    .as_ref()
                    .map(|e| json_str(e))
                    .unwrap_or(JsonValue::Null),
            ),
        ])
    }
}

pub fn normalize_target(raw: &str) -> NormalizedTarget {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return NormalizedTarget::err(raw, "Please enter a domain name or URL.");
    }
    if trimmed.len() > 2048 {
        return NormalizedTarget::err(raw, "Target URL exceeds the 2048-character limit.");
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return NormalizedTarget::err(raw, "Target must not contain whitespace or control characters.");
    }

    // Extract scheme if present; reject non-http(s) schemes explicitly.
    let (scheme, rest) = if let Some(idx) = trimmed.find("://") {
        let s = trimmed[..idx].to_ascii_lowercase();
        if s != "http" && s != "https" {
            return NormalizedTarget::err(
                raw,
                "Only http:// and https:// targets are supported.",
            );
        }
        (s, &trimmed[idx + 3..])
    } else if trimmed.starts_with("//") {
        ("https".to_string(), &trimmed[2..])
    } else {
        // Guard against schemes like javascript:, file:, data:, ftp:
        if let Some(colon) = trimmed.find(':') {
            let prefix = &trimmed[..colon];
            if prefix
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.')
                && !prefix.contains('.')
                && rest_is_non_port(&trimmed[colon + 1..])
            {
                return NormalizedTarget::err(
                    raw,
                    "Unsupported URI scheme. Enter a domain or http(s) URL.",
                );
            }
        }
        ("https".to_string(), trimmed)
    };

    // Split authority from path/query/fragment
    let authority_end = rest
        .find(|c| c == '/' || c == '?' || c == '#')
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let remainder = &rest[authority_end..];

    if authority.is_empty() {
        return NormalizedTarget::err(raw, "Missing hostname in target URL.");
    }
    if authority.contains('@') {
        return NormalizedTarget::err(
            raw,
            "Embedded credentials (user:pass@host) are not allowed.",
        );
    }

    // Parse host and optional port
    let (host_raw, port) = if authority.starts_with('[') {
        let Some(close) = authority.find(']') else {
            return NormalizedTarget::err(raw, "Malformed IPv6 literal in target.");
        };
        let host = &authority[1..close];
        let after = &authority[close + 1..];
        let port = if after.is_empty() {
            None
        } else if let Some(p_str) = after.strip_prefix(':') {
            match parse_allowed_port(p_str) {
                Ok(p) => Some(p),
                Err(msg) => return NormalizedTarget::err(raw, msg),
            }
        } else {
            return NormalizedTarget::err(raw, "Invalid characters after IPv6 address.");
        };
        (host.to_ascii_lowercase(), port)
    } else if let Some(colon) = authority.rfind(':') {
        let host = &authority[..colon];
        let p_str = &authority[colon + 1..];
        let port = match parse_allowed_port(p_str) {
            Ok(p) => Some(p),
            Err(msg) => return NormalizedTarget::err(raw, msg),
        };
        (host.to_ascii_lowercase(), port)
    } else {
        (authority.to_ascii_lowercase(), None)
    };

    let hostname = host_raw.trim_end_matches('.').to_string();
    if hostname.is_empty() {
        return NormalizedTarget::err(raw, "Hostname cannot be empty.");
    }
    if hostname.len() > 253 {
        return NormalizedTarget::err(raw, "Hostname exceeds maximum DNS length (253).");
    }

    let is_ipv6 = hostname.contains(':');
    let is_ipv4 = !is_ipv6 && looks_like_ipv4(&hostname);
    let is_ip_literal = is_ipv4 || is_ipv6;

    if is_ip_literal {
        return NormalizedTarget::err(
            raw,
            "Direct IP address scanning is disabled. Enter a public domain name you own or are authorized to test.",
        );
    }

    if !is_valid_domain(&hostname) {
        return NormalizedTarget::err(
            raw,
            "Invalid domain name. Use a valid hostname like example.com.",
        );
    }

    // Reject internal / loopback reserved names early on client & WASM layer
    if is_blocked_hostname(&hostname) {
        return NormalizedTarget::err(
            raw,
            "Local, internal, and reserved hostnames are blocked for safety.",
        );
    }

    // Keep path sanitized (strip fragments; cap path length)
    let path_part = remainder.split('#').next().unwrap_or("");
    let path = if path_part.is_empty() {
        "/".to_string()
    } else if path_part.starts_with('/') {
        path_part.to_string()
    } else {
        format!("/{path_part}")
    };

    let default_port = if scheme == "https" { 443 } else { 80 };
    let port_suffix = match port {
        Some(p) if p != default_port => format!(":{p}"),
        _ => String::new(),
    };
    let normalized_url = format!("{scheme}://{hostname}{port_suffix}{path}");
    let domain = extract_registrable_hint(&hostname);

    NormalizedTarget {
        valid: true,
        raw_input: raw.to_string(),
        normalized_url,
        scheme,
        hostname,
        domain,
        port,
        path,
        is_ip_literal: false,
        error: None,
    }
}

fn rest_is_non_port(rest: &str) -> bool {
    let part = rest
        .split(|c| c == '/' || c == '?' || c == '#')
        .next()
        .unwrap_or("");
    part.is_empty() || !part.chars().all(|c| c.is_ascii_digit())
}

fn parse_allowed_port(p_str: &str) -> Result<u16, &'static str> {
    if p_str.is_empty() || !p_str.chars().all(|c| c.is_ascii_digit()) {
        return Err("Invalid port number.");
    }
    let port = p_str.parse::<u16>().map_err(|_| "Port number out of range.")?;
    if port != 80 && port != 443 {
        return Err("Only standard web ports (80 and 443) are permitted.");
    }
    Ok(port)
}

fn looks_like_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts
        .iter()
        .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

fn is_valid_domain(hostname: &str) -> bool {
    let labels: Vec<&str> = hostname.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
    }
    // TLD must not be all numeric
    if let Some(tld) = labels.last() {
        if tld.len() < 2 || tld.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    true
}

pub fn is_blocked_hostname(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if h == "localhost" || h == "metadata" || h == "metadata.google.internal" {
        return true;
    }
    for suffix in [
        ".localhost",
        ".local",
        ".internal",
        ".home.arpa",
        ".lan",
        ".localdomain",
        ".invalid",
        ".test",
    ] {
        if h.ends_with(suffix) {
            return true;
        }
    }
    false
}

/// Best-effort registrable domain extraction handling common two-level public suffixes.
fn extract_registrable_hint(hostname: &str) -> String {
    let labels: Vec<&str> = hostname.split('.').collect();
    if labels.len() <= 2 {
        return hostname.to_string();
    }
    let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    let multi_suffixes = [
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "co.nz",
        "com.br", "com.bd", "edu.bd", "gov.bd", "ac.bd", "co.in", "com.sg",
    ];
    if multi_suffixes.contains(&last_two.as_str()) && labels.len() >= 3 {
        format!(
            "{}.{}",
            labels[labels.len() - 3],
            last_two
        )
    } else {
        last_two
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_domain_and_url() {
        let t = normalize_target("  Example.COM/app#frag ");
        assert!(t.valid);
        assert_eq!(t.normalized_url, "https://example.com/app");
        assert_eq!(t.hostname, "example.com");
        assert_eq!(t.domain, "example.com");

        let sub = normalize_target("https://app.sub.example.co.uk/");
        assert!(sub.valid);
        assert_eq!(sub.domain, "example.co.uk");
    }

    #[test]
    fn blocks_unsafe_targets() {
        assert!(!normalize_target("http://localhost").valid);
        assert!(!normalize_target("http://127.0.0.1").valid);
        assert!(!normalize_target("http://169.254.169.254/latest/meta-data/").valid);
        assert!(!normalize_target("http://[::1]/").valid);
        assert!(!normalize_target("https://example.com:8443").valid);
        assert!(!normalize_target("javascript:alert(1)").valid);
        assert!(!normalize_target("http://user:pass@example.com").valid);
        assert!(!normalize_target("internal.local").valid);
    }
}
