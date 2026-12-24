//! Set-Cookie security attribute parser.

use crate::json::{json_obj, json_str, JsonValue};

#[derive(Debug, Clone)]
pub struct CookieAnalysis {
    pub name: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<String>,
    pub has_host_prefix: bool,
    pub has_secure_prefix: bool,
    pub path: Option<String>,
    pub domain: Option<String>,
    pub issues: Vec<String>,
    pub status: &'static str, // "good" | "warning"
}

impl CookieAnalysis {
    pub fn to_json(&self) -> JsonValue {
        json_obj(vec![
            ("name", json_str(&self.name)),
            ("secure", JsonValue::Bool(self.secure)),
            ("httpOnly", JsonValue::Bool(self.http_only)),
            (
                "sameSite",
                self.same_site
                    .as_ref()
                    .map(|s| json_str(s))
                    .unwrap_or(JsonValue::Null),
            ),
            ("hasHostPrefix", JsonValue::Bool(self.has_host_prefix)),
            ("hasSecurePrefix", JsonValue::Bool(self.has_secure_prefix)),
            (
                "path",
                self.path
                    .as_ref()
                    .map(|s| json_str(s))
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "domain",
                self.domain
                    .as_ref()
                    .map(|s| json_str(s))
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "issues",
                JsonValue::Array(self.issues.iter().map(json_str).collect()),
            ),
            ("status", json_str(self.status)),
        ])
    }
}

pub fn analyze_cookies(set_cookies: &[String], is_https: bool) -> Vec<CookieAnalysis> {
    let mut results = Vec::new();
    for raw in set_cookies {
        let mut parts = raw.split(';');
        let Some(name_val) = parts.next() else {
            continue;
        };
        let name = name_val
            .split('=')
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if name.is_empty() {
            continue;
        }

        let mut secure = false;
        let mut http_only = false;
        let mut same_site = None;
        let mut path = None;
        let mut domain = None;

        for attr in parts {
            let trimmed = attr.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                let kl = k.trim().to_ascii_lowercase();
                let vv = v.trim().to_string();
                match kl.as_str() {
                    "samesite" => same_site = Some(vv),
                    "path" => path = Some(vv),
                    "domain" => domain = Some(vv),
                    _ => {}
                }
            } else {
                match trimmed.to_ascii_lowercase().as_str() {
                    "secure" => secure = true,
                    "httponly" => http_only = true,
                    _ => {}
                }
            }
        }

        let has_host_prefix = name.starts_with("__Host-");
        let has_secure_prefix = name.starts_with("__Secure-");
        let mut issues = Vec::new();

        if !secure {
            issues.push("Cookie missing Secure attribute; it may be sent over unencrypted HTTP.".to_string());
        }
        if !http_only {
            issues.push("Cookie missing HttpOnly attribute; review whether client-side JavaScript needs access.".to_string());
        }
        match same_site.as_deref().map(|s| s.to_ascii_lowercase()) {
            None => issues.push("Cookie missing SameSite attribute; browsers default to Lax, but explicit setting is clearer.".to_string()),
            Some(ref s) if s == "none" && !secure => {
                issues.push("SameSite=None requires the Secure attribute in modern browsers.".to_string());
            }
            Some(ref s) if s != "strict" && s != "lax" && s != "none" => {
                issues.push(format!("Unrecognized SameSite value '{}'.", s));
            }
            _ => {}
        }
        if has_host_prefix && (!secure || path.as_deref() != Some("/") || domain.is_some()) {
            issues.push("__Host- prefix expects Secure, Path=/, and no Domain attribute.".to_string());
        }
        if has_secure_prefix && !secure && is_https {
            issues.push("__Secure- prefix requires the Secure attribute.".to_string());
        }

        let status = if issues.is_empty() { "good" } else { "warning" };
        results.push(CookieAnalysis {
            name,
            secure,
            http_only,
            same_site,
            has_host_prefix,
            has_secure_prefix,
            path,
            domain,
            issues,
            status,
        });
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cookie_flags() {
        let cookies = vec![
            "session=secret; Secure; HttpOnly; SameSite=Strict; Path=/".to_string(),
            "prefs=dark".to_string(),
        ];
        let out = analyze_cookies(&cookies, true);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].status, "good");
        assert_eq!(out[1].status, "warning");
        assert_eq!(out[1].issues.len(), 3);
    }
}
