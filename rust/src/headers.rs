//! HTTP security-header parsing and information disclosure detection.

use crate::json::{json_obj, json_str, JsonValue};
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct HeaderCheck {
    pub key: &'static str,
    pub name: &'static str,
    pub present: bool,
    pub value: Option<String>,
    pub status: &'static str, // "good" | "warning" | "missing"
    pub notes: Vec<String>,
    pub directives: BTreeMap<String, String>,
}

impl HeaderCheck {
    pub fn to_json(&self) -> JsonValue {
        let mut dir_map = BTreeMap::new();
        for (k, v) in &self.directives {
            dir_map.insert(k.clone(), json_str(v));
        }
        json_obj(vec![
            ("key", json_str(self.key)),
            ("name", json_str(self.name)),
            ("present", JsonValue::Bool(self.present)),
            (
                "value",
                self.value
                    .as_ref()
                    .map(|v| json_str(v))
                    .unwrap_or(JsonValue::Null),
            ),
            ("status", json_str(self.status)),
            (
                "notes",
                JsonValue::Array(self.notes.iter().map(json_str).collect()),
            ),
            ("directives", JsonValue::Object(dir_map)),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct DisclosureItem {
    pub header: String,
    pub value: String,
    pub has_version: bool,
    pub category: String,
    pub note: String,
}

impl DisclosureItem {
    pub fn to_json(&self) -> JsonValue {
        json_obj(vec![
            ("header", json_str(&self.header)),
            ("value", json_str(&self.value)),
            ("hasVersion", JsonValue::Bool(self.has_version)),
            ("category", json_str(&self.category)),
            ("note", json_str(&self.note)),
        ])
    }
}

pub fn analyze_security_headers(headers: &BTreeMap<String, String>, is_https: bool) -> Vec<HeaderCheck> {
    vec![
        check_csp(headers.get("content-security-policy")),
        check_hsts(headers.get("strict-transport-security"), is_https),
        check_xcto(headers.get("x-content-type-options")),
        check_xfo(headers.get("x-frame-options"), headers.get("content-security-policy")),
        check_referrer_policy(headers.get("referrer-policy")),
        check_permissions_policy(headers.get("permissions-policy")),
        check_coop(headers.get("cross-origin-opener-policy")),
        check_corp(headers.get("cross-origin-resource-policy")),
    ]
}

fn check_csp(val: Option<&String>) -> HeaderCheck {
    let Some(raw) = val else {
        return HeaderCheck {
            key: "csp",
            name: "Content-Security-Policy",
            present: false,
            value: None,
            status: "missing",
            notes: vec!["No Content-Security-Policy header observed in the response.".to_string()],
            directives: BTreeMap::new(),
        };
    };

    let mut directives = BTreeMap::new();
    let mut notes = Vec::new();
    let mut warning = false;

    for part in raw.split(';') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let mut iter = p.splitn(2, char::is_whitespace);
        let name = iter.next().unwrap_or("").to_ascii_lowercase();
        let value = iter.next().unwrap_or("").trim().to_string();
        directives.insert(name, value);
    }

    let lower = raw.to_ascii_lowercase();
    if lower.contains("'unsafe-eval'") {
        warning = true;
        notes.push("Directive includes 'unsafe-eval', which relaxes script execution restrictions.".to_string());
    }
    if let Some(script_src) = directives.get("script-src").or_else(|| directives.get("default-src")) {
        let sl = script_src.to_ascii_lowercase();
        if sl.contains("'unsafe-inline'") && !sl.contains("nonce-") && !sl.contains("sha256-") && !sl.contains("strict-dynamic") {
            warning = true;
            notes.push("Script policy allows 'unsafe-inline' without a nonce, hash, or 'strict-dynamic'.".to_string());
        }
        if sl.split_whitespace().any(|t| t == "*" || t == "https:" || t == "http:") {
            warning = true;
            notes.push("Script policy contains an overly broad wildcard or scheme source.".to_string());
        }
    } else if !directives.contains_key("default-src") && !directives.contains_key("frame-ancestors") {
        warning = true;
        notes.push("CSP does not declare default-src or script-src directives.".to_string());
    }

    if !directives.contains_key("object-src") {
        notes.push("Consider adding object-src 'none' to disable legacy plugin embedding.".to_string());
    }
    if !directives.contains_key("base-uri") {
        notes.push("Consider restricting base-uri (e.g., 'self') to prevent base tag injection.".to_string());
    }
    if directives.contains_key("upgrade-insecure-requests") {
        notes.push("Enables upgrade-insecure-requests for subresources.".to_string());
    }
    if notes.is_empty() {
        notes.push("Restrictive Content-Security-Policy header observed.".to_string());
    }

    HeaderCheck {
        key: "csp",
        name: "Content-Security-Policy",
        present: true,
        value: Some(truncate(raw, 420)),
        status: if warning { "warning" } else { "good" },
        notes,
        directives,
    }
}

fn check_hsts(val: Option<&String>, is_https: bool) -> HeaderCheck {
    let Some(raw) = val else {
        return HeaderCheck {
            key: "hsts",
            name: "Strict-Transport-Security",
            present: false,
            value: None,
            status: "missing",
            notes: vec![if is_https {
                "No HSTS header observed. Browsers may initially attempt plain HTTP on future visits.".to_string()
            } else {
                "Response was not served over HTTPS and no HSTS header was observed.".to_string()
            }],
            directives: BTreeMap::new(),
        };
    };

    let mut directives = BTreeMap::new();
    for part in raw.split(';') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((k, v)) = p.split_once('=') {
            directives.insert(k.trim().to_ascii_lowercase(), v.trim().trim_matches('"').to_string());
        } else {
            directives.insert(p.to_ascii_lowercase(), "true".to_string());
        }
    }

    let max_age = directives
        .get("max-age")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let mut notes = Vec::new();
    let mut status = "good";

    if max_age == 0 {
        status = "warning";
        notes.push("max-age is 0 or missing, effectively disabling HSTS protection.".to_string());
    } else if max_age < 15_552_000 {
        status = "warning";
        notes.push(format!("max-age is {max_age}s (< 180 days). Consider 31536000s (1 year) or longer."));
    } else {
        notes.push(format!("Strong max-age configured ({max_age}s)."));
    }

    if !directives.contains_key("includesubdomains") {
        notes.push("includeSubDomains directive is not set (subdomains may not be covered).".to_string());
    } else {
        notes.push("includeSubDomains is enabled.".to_string());
    }
    if directives.contains_key("preload") {
        notes.push("preload directive is present.".to_string());
    }

    HeaderCheck {
        key: "hsts",
        name: "Strict-Transport-Security",
        present: true,
        value: Some(truncate(raw, 200)),
        status,
        notes,
        directives,
    }
}

fn check_xcto(val: Option<&String>) -> HeaderCheck {
    let Some(raw) = val else {
        return HeaderCheck {
            key: "xcto",
            name: "X-Content-Type-Options",
            present: false,
            value: None,
            status: "missing",
            notes: vec!["Header is missing. Setting nosniff helps prevent MIME-type sniffing.".to_string()],
            directives: BTreeMap::new(),
        };
    };
    let ok = raw.trim().eq_ignore_ascii_case("nosniff");
    HeaderCheck {
        key: "xcto",
        name: "X-Content-Type-Options",
        present: true,
        value: Some(truncate(raw, 100)),
        status: if ok { "good" } else { "warning" },
        notes: vec![if ok {
            "Properly set to nosniff.".to_string()
        } else {
            format!("Unexpected value '{}'; recommended value is 'nosniff'.", truncate(raw, 60))
        }],
        directives: BTreeMap::new(),
    }
}

fn check_xfo(val: Option<&String>, csp: Option<&String>) -> HeaderCheck {
    let has_frame_ancestors = csp
        .map(|c| c.to_ascii_lowercase().contains("frame-ancestors"))
        .unwrap_or(false);

    let Some(raw) = val else {
        return HeaderCheck {
            key: "xfo",
            name: "X-Frame-Options",
            present: false,
            value: None,
            status: if has_frame_ancestors { "good" } else { "missing" },
            notes: vec![if has_frame_ancestors {
                "X-Frame-Options is absent, though CSP frame-ancestors is present and supersedes it in modern browsers.".to_string()
            } else {
                "Neither X-Frame-Options nor CSP frame-ancestors was observed; pages may be embeddable in frames.".to_string()
            }],
            directives: BTreeMap::new(),
        };
    };
    let upper = raw.trim().to_ascii_uppercase();
    let ok = upper == "DENY" || upper == "SAMEORIGIN";
    HeaderCheck {
        key: "xfo",
        name: "X-Frame-Options",
        present: true,
        value: Some(truncate(raw, 100)),
        status: if ok { "good" } else { "warning" },
        notes: vec![if ok {
            format!("Frame embedding restricted using {upper}.")
        } else {
            "Value is not DENY or SAMEORIGIN; ALLOW-FROM is deprecated in modern browsers.".to_string()
        }],
        directives: BTreeMap::new(),
    }
}

fn check_referrer_policy(val: Option<&String>) -> HeaderCheck {
    let Some(raw) = val else {
        return HeaderCheck {
            key: "referrer-policy",
            name: "Referrer-Policy",
            present: false,
            value: None,
            status: "missing",
            notes: vec!["Header is missing. Modern browsers fall back to strict-origin-when-cross-origin, but explicit declaration is recommended.".to_string()],
            directives: BTreeMap::new(),
        };
    };
    let tokens: Vec<String> = raw
        .split(',')
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    let effective = tokens.last().map(|s| s.as_str()).unwrap_or("");
    let strong = matches!(
        effective,
        "no-referrer"
            | "same-origin"
            | "strict-origin"
            | "strict-origin-when-cross-origin"
    );
    let weak = matches!(effective, "unsafe-url" | "no-referrer-when-downgrade" | "origin-when-cross-origin");
    HeaderCheck {
        key: "referrer-policy",
        name: "Referrer-Policy",
        present: true,
        value: Some(truncate(raw, 120)),
        status: if strong {
            "good"
        } else if weak {
            "warning"
        } else {
            "good"
        },
        notes: vec![if strong {
            format!("Effective policy '{effective}' limits cross-origin referrer leakage.")
        } else if weak {
            format!("Policy '{effective}' may expose full URL paths across origins.")
        } else {
            format!("Configured policy: '{effective}'.")
        }],
        directives: BTreeMap::new(),
    }
}

fn check_permissions_policy(val: Option<&String>) -> HeaderCheck {
    let Some(raw) = val else {
        return HeaderCheck {
            key: "permissions-policy",
            name: "Permissions-Policy",
            present: false,
            value: None,
            status: "missing",
            notes: vec!["No Permissions-Policy header observed to explicitly limit browser APIs (camera, microphone, geolocation).".to_string()],
            directives: BTreeMap::new(),
        };
    };
    let count = raw.split(',').filter(|p| !p.trim().is_empty()).count();
    HeaderCheck {
        key: "permissions-policy",
        name: "Permissions-Policy",
        present: true,
        value: Some(truncate(raw, 300)),
        status: if count > 0 { "good" } else { "warning" },
        notes: vec![format!("Declares {count} browser feature permission directive(s).")],
        directives: BTreeMap::new(),
    }
}

fn check_coop(val: Option<&String>) -> HeaderCheck {
    let Some(raw) = val else {
        return HeaderCheck {
            key: "coop",
            name: "Cross-Origin-Opener-Policy",
            present: false,
            value: None,
            status: "missing",
            notes: vec!["No Cross-Origin-Opener-Policy header observed. Setting same-origin helps isolate browsing contexts.".to_string()],
            directives: BTreeMap::new(),
        };
    };
    let lower = raw.trim().to_ascii_lowercase();
    let ok = lower == "same-origin" || lower == "same-origin-allow-popups";
    HeaderCheck {
        key: "coop",
        name: "Cross-Origin-Opener-Policy",
        present: true,
        value: Some(truncate(raw, 120)),
        status: if ok { "good" } else { "warning" },
        notes: vec![if ok {
            format!("Browsing context isolation configured ({lower}).")
        } else {
            format!("Value '{lower}' does not provide full opener isolation.")
        }],
        directives: BTreeMap::new(),
    }
}

fn check_corp(val: Option<&String>) -> HeaderCheck {
    let Some(raw) = val else {
        return HeaderCheck {
            key: "corp",
            name: "Cross-Origin-Resource-Policy",
            present: false,
            value: None,
            status: "missing",
            notes: vec!["No Cross-Origin-Resource-Policy header observed.".to_string()],
            directives: BTreeMap::new(),
        };
    };
    let lower = raw.trim().to_ascii_lowercase();
    let ok = matches!(lower.as_str(), "same-origin" | "same-site" | "cross-origin");
    HeaderCheck {
        key: "corp",
        name: "Cross-Origin-Resource-Policy",
        present: true,
        value: Some(truncate(raw, 120)),
        status: if ok && lower != "cross-origin" {
            "good"
        } else if lower == "cross-origin" {
            "warning"
        } else {
            "warning"
        },
        notes: vec![match lower.as_str() {
            "same-origin" => "Resources restricted to same-origin requests.".to_string(),
            "same-site" => "Resources restricted to same-site requests.".to_string(),
            "cross-origin" => "Explicitly permits cross-origin embedding (verify intended for public assets only).".to_string(),
            _ => format!("Non-standard CORP value '{lower}'."),
        }],
        directives: BTreeMap::new(),
    }
}

pub fn detect_information_disclosure(headers: &BTreeMap<String, String>) -> Vec<DisclosureItem> {
    let candidates: [(&str, &str, &str); 9] = [
        ("server", "Server", "Server software banner exposed in HTTP responses."),
        ("x-powered-by", "Framework/Runtime", "Backend runtime or framework hint advertised."),
        ("x-aspnet-version", "Framework/Runtime", "ASP.NET version header exposed."),
        ("x-aspnetmvc-version", "Framework/Runtime", "ASP.NET MVC version header exposed."),
        ("x-generator", "CMS/Generator", "Site generator metadata header exposed."),
        ("x-drupal-cache", "CMS", "Drupal cache header hints at CMS platform."),
        ("x-runtime", "Timing/Backend", "Backend execution timing header exposed."),
        ("via", "Proxy/CDN", "Upstream proxy or CDN routing metadata exposed."),
        ("x-vercel-id", "Hosting/CDN", "Vercel edge routing identifier observed."),
    ];

    let mut items = Vec::new();
    for (key, category, note) in candidates {
        if let Some(val) = headers.get(key) {
            let v = val.trim();
            if v.is_empty() {
                continue;
            }
            let has_version = contains_version_pattern(v);
            items.push(DisclosureItem {
                header: key.to_string(),
                value: truncate(v, 140),
                has_version,
                category: category.to_string(),
                note: if has_version {
                    format!("{note} Appears to include a specific version string.")
                } else {
                    note.to_string()
                },
            });
        }
    }
    items
}

pub fn contains_version_pattern(value: &str) -> bool {
    let bytes = value.as_bytes();
    for i in 0..bytes.len().saturating_sub(2) {
        if bytes[i].is_ascii_digit() && bytes[i + 1] == b'.' && bytes[i + 2].is_ascii_digit() {
            return true;
        }
    }
    false
}

pub fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars).collect();
        out.push('…');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyzes_present_and_missing_headers() {
        let mut h = BTreeMap::new();
        h.insert("strict-transport-security".to_string(), "max-age=31536000; includeSubDomains".to_string());
        h.insert("x-content-type-options".to_string(), "nosniff".to_string());
        h.insert("server".to_string(), "nginx/1.24.0".to_string());

        let checks = analyze_security_headers(&h, true);
        assert_eq!(checks.len(), 8);
        let hsts = checks.iter().find(|c| c.key == "hsts").unwrap();
        assert_eq!(hsts.status, "good");
        let csp = checks.iter().find(|c| c.key == "csp").unwrap();
        assert_eq!(csp.status, "missing");

        let disc = detect_information_disclosure(&h);
        assert_eq!(disc.len(), 1);
        assert!(disc[0].has_version);
    }
}
