//! Probabilistic technology fingerprinting from publicly observable HTTP headers and HTML snippets.

use crate::json::{json_obj, json_str, JsonValue};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone)]
pub struct TechHint {
    pub name: &'static str,
    pub category: &'static str,
    pub confidence: &'static str, // "High" | "Medium" | "Low"
    pub evidence: String,
}

impl TechHint {
    pub fn to_json(&self) -> JsonValue {
        json_obj(vec![
            ("name", json_str(self.name)),
            ("category", json_str(self.category)),
            ("confidence", json_str(self.confidence)),
            ("evidence", json_str(&self.evidence)),
        ])
    }
}

pub fn fingerprint_technologies(
    headers: &BTreeMap<String, String>,
    body_sample: &str,
) -> Vec<TechHint> {
    let mut hints = Vec::new();
    let mut seen = BTreeSet::new();
    let body_lc = body_sample.to_ascii_lowercase();

    let server = headers.get("server").map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    let powered = headers.get("x-powered-by").map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    let generator = headers.get("x-generator").map(|s| s.to_ascii_lowercase()).unwrap_or_default();

    let mut add = |name: &'static str, category: &'static str, confidence: &'static str, evidence: String| {
        if seen.insert((name, category)) {
            hints.push(TechHint { name, category, confidence, evidence });
        }
    };

    // CDN / Hosting
    if server.contains("cloudflare") || headers.contains_key("cf-ray") {
        add("Cloudflare", "CDN", "High", "CF-Ray / Server header observed".into());
    }
    if server.contains("vercel") || headers.contains_key("x-vercel-id") || headers.contains_key("x-vercel-cache") {
        add("Vercel", "Hosting", "High", "x-vercel-* / Server header observed".into());
    }
    if headers.contains_key("x-amz-cf-id") || server.contains("cloudfront") {
        add("Amazon CloudFront", "CDN", "High", "x-amz-cf-id header observed".into());
    }
    if headers.contains_key("x-netlify") || server.contains("netlify") || headers.contains_key("x-nf-request-id") {
        add("Netlify", "Hosting", "High", "Netlify routing header observed".into());
    }
    if headers.contains_key("x-github-request-id") || server.contains("github.com") {
        add("GitHub Pages", "Hosting", "High", "x-github-request-id header observed".into());
    }
    if headers.contains_key("x-fastly-request-id") || server.contains("fastly") {
        add("Fastly", "CDN", "High", "Fastly request header observed".into());
    }
    if server.contains("gws") || server.contains("esf") || headers.contains_key("x-cloud-trace-context") {
        add("Google Cloud / Edge", "Hosting", "Medium", "Google edge server hint observed".into());
    }

    // Servers
    if server.contains("nginx") {
        add("nginx", "Server", "High", format!("Server header contains nginx"));
    } else if server.contains("apache") {
        add("Apache HTTP Server", "Server", "High", "Server header contains Apache".into());
    } else if server.contains("caddy") {
        add("Caddy", "Server", "High", "Server header contains Caddy".into());
    } else if server.contains("microsoft-iis") {
        add("Microsoft IIS", "Server", "High", "Server header contains Microsoft-IIS".into());
    } else if server.contains("litespeed") {
        add("LiteSpeed", "Server", "High", "Server header contains LiteSpeed".into());
    }

    // Backend / Runtime
    if powered.contains("next.js") || headers.contains_key("x-nextjs-cache") || body_lc.contains("/_next/static/") || body_lc.contains("__next_f") {
        let conf = if powered.contains("next.js") || headers.contains_key("x-nextjs-cache") {
            "High"
        } else {
            "Medium"
        };
        add("Next.js", "Frontend", conf, "Next.js asset path or header hint observed".into());
    }
    if powered.contains("express") {
        add("Express.js", "Backend", "High", "X-Powered-By references Express".into());
    }
    if powered.contains("php") {
        add("PHP", "Backend", "High", "X-Powered-By references PHP".into());
    }
    if powered.contains("asp.net") || headers.contains_key("x-aspnet-version") {
        add("ASP.NET", "Backend", "High", "ASP.NET response header observed".into());
    }
    if headers.contains_key("x-django") || body_lc.contains("csrfmiddlewaretoken") {
        add("Django", "Backend", "Low", "Form token naming pattern observed".into());
    }

    // Frontend frameworks
    if body_lc.contains("data-reactroot") || body_lc.contains("__next_data__") || body_lc.contains("/_next/static/") {
        add("React", "Frontend", "Medium", "React / Next.js DOM markers observed".into());
    }
    if body_lc.contains("data-v-") || body_lc.contains("__nuxt__") {
        add("Vue.js", "Frontend", "Medium", "Vue/Nuxt markup markers observed".into());
    }
    if body_lc.contains("__sveltekit") || body_lc.contains("data-sveltekit") {
        add("SvelteKit", "Frontend", "Medium", "SvelteKit markup markers observed".into());
    }
    if body_lc.contains("ng-version=") {
        add("Angular", "Frontend", "Medium", "ng-version attribute observed".into());
    }

    // CMS
    if body_lc.contains("/wp-content/") || body_lc.contains("/wp-includes/") || generator.contains("wordpress") {
        add("WordPress", "CMS", "Medium", "WordPress asset path or generator hint observed".into());
    }
    if body_lc.contains("cdn.shopify.com") || headers.contains_key("x-shopify-stage") {
        add("Shopify", "CMS", "High", "Shopify CDN or stage header observed".into());
    }
    if generator.contains("drupal") || headers.contains_key("x-drupal-cache") {
        add("Drupal", "CMS", "Medium", "Drupal header or generator hint observed".into());
    }
    if generator.contains("webflow") || body_lc.contains("website-files.com") {
        add("Webflow", "CMS", "Medium", "Webflow asset or generator marker observed".into());
    }

    // Analytics
    if body_lc.contains("googletagmanager.com") || body_lc.contains("google-analytics.com") || body_lc.contains("gtag(") {
        add("Google Analytics / Tag Manager", "Analytics", "Medium", "Analytics script reference observed".into());
    }
    if body_lc.contains("plausible.io") {
        add("Plausible Analytics", "Analytics", "Medium", "Plausible script reference observed".into());
    }
    if body_lc.contains("cdn.segment.com") {
        add("Segment", "Analytics", "Medium", "Segment script reference observed".into());
    }
    if body_lc.contains("static.hotjar.com") {
        add("Hotjar", "Analytics", "Medium", "Hotjar script reference observed".into());
    }
    if body_lc.contains("_vercel/insights") {
        add("Vercel Web Analytics", "Analytics", "Medium", "Vercel insights script reference observed".into());
    }

    hints
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_vercel_and_nextjs() {
        let mut h = BTreeMap::new();
        h.insert("x-vercel-id".into(), "iad1::abc".into());
        let html = r#"<script src="/_next/static/chunks/main.js"></script>"#;
        let out = fingerprint_technologies(&h, html);
        assert!(out.iter().any(|t| t.name == "Vercel" && t.confidence == "High"));
        assert!(out.iter().any(|t| t.name == "Next.js"));
    }
}
