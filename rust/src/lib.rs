//! ReconForge Core Engine (Rust -> WebAssembly)
//!
//! Exports a minimal linear-memory JSON ABI for both browser WebAssembly and Node.js:
//! - `rf_alloc(len)` / `rf_dealloc(ptr, len)`
//! - `rf_normalize_target(ptr, len) -> u64` (packed `(out_ptr << 32) | out_len`)
//! - `rf_analyze_response(ptr, len) -> u64`
//! - `rf_sha256(ptr, len) -> u64`

pub mod cookies;
pub mod cors;
pub mod fingerprint;
pub mod headers;
pub mod json;
pub mod redirects;
pub mod sha256;
pub mod target;

use std::collections::BTreeMap;
use std::slice;

use cookies::analyze_cookies;
use cors::analyze_cors;
use fingerprint::fingerprint_technologies;
use headers::{analyze_security_headers, detect_information_disclosure};
use json::{json_obj, json_str, parse_json, JsonValue};
use redirects::{analyze_redirects, RedirectHop};
use sha256::sha256_hex;
use target::normalize_target;

/// Allocate `len` bytes inside WASM linear memory for host-to-guest input buffers.
#[no_mangle]
pub extern "C" fn rf_alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return std::ptr::null_mut();
    }
    let mut boxed = vec![0u8; len].into_boxed_slice();
    let ptr = boxed.as_mut_ptr();
    std::mem::forget(boxed);
    ptr
}

/// Free memory previously allocated by `rf_alloc` or returned by an `rf_*` call.
#[no_mangle]
pub extern "C" fn rf_dealloc(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    unsafe {
        let _ = Vec::from_raw_parts(ptr, len, len);
    }
}

fn pack_output(bytes: Vec<u8>) -> u64 {
    let len = bytes.len() as u64;
    let mut boxed = bytes.into_boxed_slice();
    let ptr = boxed.as_mut_ptr() as u64;
    std::mem::forget(boxed);
    (ptr << 32) | len
}

unsafe fn read_input(ptr: *const u8, len: usize) -> String {
    if ptr.is_null() || len == 0 {
        return String::new();
    }
    let slice = slice::from_raw_parts(ptr, len);
    String::from_utf8_lossy(slice).into_owned()
}

/// Normalize and validate a user-entered domain or URL. Returns JSON.
#[no_mangle]
pub extern "C" fn rf_normalize_target(ptr: *const u8, len: usize) -> u64 {
    let input = unsafe { read_input(ptr, len) };
    let out = normalize_target(&input).to_json().to_json_string();
    pack_output(out.into_bytes())
}

/// Compute SHA-256 hex digest of arbitrary UTF-8 input. Returns JSON `{ "sha256": "..." }`.
#[no_mangle]
pub extern "C" fn rf_sha256(ptr: *const u8, len: usize) -> u64 {
    let input = unsafe { read_input(ptr, len) };
    let digest = sha256_hex(input.as_bytes());
    let out = json_obj(vec![
        ("sha256", json_str(digest)),
        ("engine", json_str("rust-wasm-1.0")),
    ])
    .to_json_string();
    pack_output(out.into_bytes())
}

/// Analyze normalized HTTP response telemetry JSON and return structured parsing results.
#[no_mangle]
pub extern "C" fn rf_analyze_response(ptr: *const u8, len: usize) -> u64 {
    let input = unsafe { read_input(ptr, len) };
    let out = match analyze_response_json(&input) {
        Ok(val) => val.to_json_string(),
        Err(err) => json_obj(vec![("error", json_str(err))]).to_json_string(),
    };
    pack_output(out.into_bytes())
}

/// Core typed analyzer callable directly from Rust tests or via the WASM ABI.
pub fn analyze_response_json(input: &str) -> Result<JsonValue, String> {
    let doc = parse_json(input)?;

    let mut headers = BTreeMap::new();
    if let Some(obj) = doc.get("headers").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                headers.insert(k.to_ascii_lowercase(), s.to_string());
            }
        }
    }

    let set_cookies: Vec<String> = doc
        .get("setCookies")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    let is_https = doc
        .get("isHttps")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    let body_sample = doc
        .get("bodySample")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let redirect_hops: Vec<RedirectHop> = doc
        .get("redirectChain")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let url = item.get("url")?.as_str()?.to_string();
                    let status_code = item.get("statusCode")?.as_u64()? as u16;
                    Some(RedirectHop { url, status_code })
                })
                .collect()
        })
        .unwrap_or_default();

    let http_probe_final_url = doc.get("httpProbeFinalUrl").and_then(|v| v.as_str());

    let header_checks = analyze_security_headers(&headers, is_https);
    let disclosures = detect_information_disclosure(&headers);
    let cookies = analyze_cookies(&set_cookies, is_https);
    let cors = analyze_cors(&headers);
    let tech_hints = fingerprint_technologies(&headers, body_sample);
    let redirect_summary = analyze_redirects(&redirect_hops, http_probe_final_url);

    // Deterministic canonical header fingerprint hash (SHA-256)
    let mut header_fingerprint_buf = String::new();
    for (k, v) in &headers {
        header_fingerprint_buf.push_str(k);
        header_fingerprint_buf.push(':');
        header_fingerprint_buf.push_str(v);
        header_fingerprint_buf.push('\n');
    }
    let header_sha256 = sha256_hex(header_fingerprint_buf.as_bytes());
    let body_sha256 = sha256_hex(body_sample.as_bytes());

    Ok(json_obj(vec![
        ("engine", json_str("rust-wasm-1.0")),
        ("headerSha256", json_str(header_sha256)),
        ("bodySha256", json_str(body_sha256)),
        ("headerCount", JsonValue::Number(headers.len() as f64)),
        (
            "securityHeaders",
            JsonValue::Array(header_checks.iter().map(|h| h.to_json()).collect()),
        ),
        (
            "disclosures",
            JsonValue::Array(disclosures.iter().map(|d| d.to_json()).collect()),
        ),
        (
            "cookies",
            JsonValue::Array(cookies.iter().map(|c| c.to_json()).collect()),
        ),
        ("cors", cors.to_json()),
        (
            "technologies",
            JsonValue::Array(tech_hints.iter().map(|t| t.to_json()).collect()),
        ),
        ("redirectSummary", redirect_summary.to_json()),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_response_pipeline() {
        let payload = r#"{
            "isHttps": true,
            "headers": {
                "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
                "x-content-type-options": "nosniff",
                "server": "nginx/1.25.1",
                "access-control-allow-origin": "*"
            },
            "setCookies": ["sid=abc; HttpOnly"],
            "bodySample": "<script src=\"/_next/static/app.js\"></script>",
            "redirectChain": [
                {"url": "http://example.com/", "statusCode": 301},
                {"url": "https://example.com/", "statusCode": 200}
            ],
            "httpProbeFinalUrl": "https://example.com/"
        }"#;
        let result = analyze_response_json(payload).unwrap();
        assert_eq!(result.get("engine").and_then(|v| v.as_str()), Some("rust-wasm-1.0"));
        assert_eq!(result.get("headerSha256").and_then(|v| v.as_str()).map(|s| s.len()), Some(64));
        assert_eq!(result.get("securityHeaders").and_then(|v| v.as_array()).map(|a| a.len()), Some(8));
        assert_eq!(result.get("disclosures").and_then(|v| v.as_array()).map(|a| a.len()), Some(1));
        assert_eq!(result.get("cookies").and_then(|v| v.as_array()).map(|a| a.len()), Some(1));
    }
}
