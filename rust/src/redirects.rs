//! Redirect chain analysis for HTTP→HTTPS upgrade and anomaly checks.

use crate::json::{json_obj, json_str, JsonValue};

#[derive(Debug, Clone)]
pub struct RedirectHop {
    pub url: String,
    pub status_code: u16,
}

#[derive(Debug, Clone)]
pub struct RedirectSummary {
    pub hop_count: usize,
    pub http_redirects_to_https: Option<bool>,
    pub has_downgrade: bool,
    pub is_long_chain: bool,
    pub cross_domain_hops: usize,
    pub final_scheme: String,
    pub notes: Vec<String>,
}

impl RedirectSummary {
    pub fn to_json(&self) -> JsonValue {
        json_obj(vec![
            ("hopCount", JsonValue::Number(self.hop_count as f64)),
            (
                "httpRedirectsToHttps",
                self.http_redirects_to_https
                    .map(JsonValue::Bool)
                    .unwrap_or(JsonValue::Null),
            ),
            ("hasDowngrade", JsonValue::Bool(self.has_downgrade)),
            ("isLongChain", JsonValue::Bool(self.is_long_chain)),
            (
                "crossDomainHops",
                JsonValue::Number(self.cross_domain_hops as f64),
            ),
            ("finalScheme", json_str(&self.final_scheme)),
            (
                "notes",
                JsonValue::Array(self.notes.iter().map(json_str).collect()),
            ),
        ])
    }
}

pub fn analyze_redirects(hops: &[RedirectHop], http_probe_final_url: Option<&str>) -> RedirectSummary {
    let mut notes = Vec::new();
    let mut has_downgrade = false;
    let mut cross_domain_hops = 0usize;

    for pair in hops.windows(2) {
        let from_scheme = scheme_of(&pair[0].url);
        let to_scheme = scheme_of(&pair[1].url);
        if from_scheme == "https" && to_scheme == "http" {
            has_downgrade = true;
            notes.push("Protocol downgrade detected (HTTPS → HTTP) inside redirect chain.".to_string());
        }
        if host_of(&pair[0].url) != host_of(&pair[1].url) {
            cross_domain_hops += 1;
        }
    }

    let hop_count = hops.len().saturating_sub(1);
    let is_long_chain = hop_count >= 3;
    if is_long_chain {
        notes.push(format!("Redirect chain has {hop_count} hops, which may slow loading or hide misconfiguration."));
    }
    if cross_domain_hops > 0 {
        notes.push(format!("Observed {cross_domain_hops} cross-host redirect transition(s)."));
    }

    let http_redirects_to_https = http_probe_final_url.map(|u| u.starts_with("https://"));
    if let Some(upgraded) = http_redirects_to_https {
        if upgraded {
            notes.push("Plain HTTP probe redirected cleanly to HTTPS.".to_string());
        } else {
            notes.push("Plain HTTP probe did not redirect to HTTPS.".to_string());
        }
    }

    let final_scheme = hops
        .last()
        .map(|h| scheme_of(&h.url).to_string())
        .unwrap_or_default();

    RedirectSummary {
        hop_count,
        http_redirects_to_https,
        has_downgrade,
        is_long_chain,
        cross_domain_hops,
        final_scheme,
        notes,
    }
}

fn scheme_of(url: &str) -> &str {
    url.split("://").next().unwrap_or("")
}

fn host_of(url: &str) -> &str {
    let rest = url.split("://").nth(1).unwrap_or(url);
    rest.split('/').next().unwrap_or(rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_https_downgrade() {
        let hops = vec![
            RedirectHop { url: "https://example.com/".into(), status_code: 301 },
            RedirectHop { url: "http://example.com/login".into(), status_code: 200 },
        ];
        let s = analyze_redirects(&hops, Some("https://example.com/"));
        assert!(s.has_downgrade);
        assert_eq!(s.hop_count, 1);
    }
}
