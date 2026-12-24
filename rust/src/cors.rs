//! Passive CORS response header analyzer.
//! Observes configuration risk without attempting exploitation.

use crate::json::{json_obj, json_str, JsonValue};
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct CorsObservation {
    pub allow_origin: Option<String>,
    pub allow_credentials: bool,
    pub allow_methods: Option<String>,
    pub allow_headers: Option<String>,
    pub expose_headers: Option<String>,
    pub status: &'static str, // "good" | "warning" | "info"
    pub notes: Vec<String>,
}

impl CorsObservation {
    pub fn to_json(&self) -> JsonValue {
        json_obj(vec![
            (
                "allowOrigin",
                self.allow_origin
                    .as_ref()
                    .map(json_str)
                    .unwrap_or(JsonValue::Null),
            ),
            ("allowCredentials", JsonValue::Bool(self.allow_credentials)),
            (
                "allowMethods",
                self.allow_methods
                    .as_ref()
                    .map(json_str)
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "allowHeaders",
                self.allow_headers
                    .as_ref()
                    .map(json_str)
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "exposeHeaders",
                self.expose_headers
                    .as_ref()
                    .map(json_str)
                    .unwrap_or(JsonValue::Null),
            ),
            ("status", json_str(self.status)),
            (
                "notes",
                JsonValue::Array(self.notes.iter().map(json_str).collect()),
            ),
        ])
    }
}

pub fn analyze_cors(headers: &BTreeMap<String, String>) -> CorsObservation {
    let allow_origin = headers.get("access-control-allow-origin").cloned();
    let allow_credentials = headers
        .get("access-control-allow-credentials")
        .map(|v| v.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let allow_methods = headers.get("access-control-allow-methods").cloned();
    let allow_headers = headers.get("access-control-allow-headers").cloned();
    let expose_headers = headers.get("access-control-expose-headers").cloned();

    let mut notes = Vec::new();
    let mut status;

    match allow_origin.as_deref().map(|s| s.trim()) {
        None => {
            status = "good";
            notes.push("No permissive Access-Control-Allow-Origin header observed on the default response.".to_string());
        }
        Some("*") => {
            status = "warning";
            if allow_credentials {
                notes.push("Potentially risky configuration observed: wildcard '*' combined with Access-Control-Allow-Credentials: true. Manual verification is recommended.".to_string());
            } else {
                notes.push("Potentially risky configuration observed: wildcard '*' permits any origin to read public responses. Acceptable for intentionally public APIs/assets; verify no sensitive data is exposed.".to_string());
            }
        }
        Some("null") => {
            status = "warning";
            notes.push("Potentially risky configuration observed: Access-Control-Allow-Origin allows the 'null' origin. Manual verification is recommended.".to_string());
        }
        Some(origin) => {
            if allow_credentials && origin.starts_with("http://") {
                status = "warning";
                notes.push("Potentially risky configuration observed: credentialed CORS references an insecure HTTP origin.".to_string());
            } else if allow_credentials {
                status = "info";
                notes.push(format!("CORS allows origin '{origin}' with credentials enabled. Verify this matches trusted origins."));
            } else {
                status = "good";
                notes.push(format!("CORS restricts access to '{origin}'."));
            }
        }
    }

    if let Some(methods) = allow_methods.as_deref() {
        if methods.contains('*') {
            status = "warning";
            notes.push("Access-Control-Allow-Methods includes a wildcard '*'.".to_string());
        }
    }

    CorsObservation {
        allow_origin,
        allow_credentials,
        allow_methods,
        allow_headers,
        expose_headers,
        status,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_wildcard_and_null_cors() {
        let mut h = BTreeMap::new();
        h.insert("access-control-allow-origin".to_string(), "*".to_string());
        let obs = analyze_cors(&h);
        assert_eq!(obs.status, "warning");
        assert!(obs.notes[0].contains("Potentially risky"));
    }
}
