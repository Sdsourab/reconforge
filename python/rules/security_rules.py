"""Defensive security classification rules for ReconForge.

Each rule inspects structured, non-destructive telemetry gathered from the
target and produces clear, ethically phrased findings without claiming that
missing headers or passive observations prove exploitable vulnerabilities.
"""

from __future__ import annotations

from typing import Any, Dict, List


Finding = Dict[str, Any]


def _make_finding(
    finding_id: str,
    title: str,
    category: str,
    severity: str,  # "critical" | "high" | "medium" | "low" | "info" | "pass"
    status: str,
    why_it_matters: str,
    evidence: str,
    recommendation: str,
    confidence: str = "High",
) -> Finding:
    return {
        "id": finding_id,
        "title": title,
        "category": category,
        "severity": severity,
        "status": status,
        "whyItMatters": why_it_matters,
        "evidence": evidence,
        "recommendation": recommendation,
        "confidence": confidence,
    }


HEADER_METADATA: Dict[str, Dict[str, str]] = {
    "csp": {
        "title": "Content-Security-Policy",
        "severity_missing": "medium",
        "severity_warning": "low",
        "why": (
            "Content-Security-Policy restricts where scripts, styles, frames, and other "
            "resources can load from, reducing the impact of certain cross-site scripting (XSS) "
            "and client-side injection issues. A missing header does not by itself prove the site is vulnerable."
        ),
        "rec_missing": (
            "Deploy a Content-Security-Policy tailored to your application (starting in Report-Only "
            "mode if needed) and avoid unnecessary 'unsafe-inline' or 'unsafe-eval' directives."
        ),
        "rec_warning": (
            "Review relaxed CSP directives (such as 'unsafe-inline', 'unsafe-eval', or wildcards) "
            "and consider nonces, hashes, or 'strict-dynamic' where supported."
        ),
    },
    "hsts": {
        "title": "Strict-Transport-Security (HSTS)",
        "severity_missing": "medium",
        "severity_warning": "low",
        "why": (
            "HSTS tells browsers to always connect over HTTPS, reducing exposure to initial "
            "plain-HTTP downgrade or interception attempts."
        ),
        "rec_missing": (
            "Configure Strict-Transport-Security with at least max-age=31536000 (1 year). "
            "Add includeSubDomains and preload only after verifying all subdomains support HTTPS."
        ),
        "rec_warning": (
            "Increase HSTS max-age to at least 15552000–31536000 seconds and evaluate adding "
            "includeSubDomains once all subdomains are HTTPS-ready."
        ),
    },
    "xcto": {
        "title": "X-Content-Type-Options",
        "severity_missing": "low",
        "severity_warning": "low",
        "why": (
            "Setting 'nosniff' instructs browsers not to guess MIME types differently from the "
            "Content-Type header, helping limit certain content-sniffing behaviors."
        ),
        "rec_missing": "Add the header: X-Content-Type-Options: nosniff.",
        "rec_warning": "Ensure the header value is set strictly to 'nosniff'.",
    },
    "xfo": {
        "title": "X-Frame-Options / Frame Ancestors",
        "severity_missing": "low",
        "severity_warning": "low",
        "why": (
            "Clickjacking protections prevent untrusted sites from embedding sensitive pages "
            "inside hidden frames."
        ),
        "rec_missing": (
            "Set X-Frame-Options: DENY or SAMEORIGIN, and/or configure the CSP "
            "frame-ancestors directive."
        ),
        "rec_warning": (
            "Replace deprecated ALLOW-FROM values with X-Frame-Options: SAMEORIGIN/DENY "
            "or CSP frame-ancestors."
        ),
    },
    "referrer-policy": {
        "title": "Referrer-Policy",
        "severity_missing": "info",
        "severity_warning": "low",
        "why": (
            "Referrer-Policy controls how much URL path or query data is sent to other sites "
            "when users follow links or load external resources."
        ),
        "rec_missing": (
            "Explicitly set Referrer-Policy: strict-origin-when-cross-origin or no-referrer."
        ),
        "rec_warning": (
            "Avoid permissive policies like unsafe-url that may leak URL paths across origins."
        ),
    },
    "permissions-policy": {
        "title": "Permissions-Policy",
        "severity_missing": "info",
        "severity_warning": "info",
        "why": (
            "Permissions-Policy allows a site to explicitly disable browser APIs (such as camera, "
            "microphone, or geolocation) that it does not need."
        ),
        "rec_missing": (
            "Add a Permissions-Policy header restricting unused sensitive browser features, "
            "e.g. camera=(), microphone=(), geolocation=()."
        ),
        "rec_warning": "Review Permissions-Policy syntax and restrict unused browser APIs.",
    },
    "coop": {
        "title": "Cross-Origin-Opener-Policy (COOP)",
        "severity_missing": "info",
        "severity_warning": "info",
        "why": (
            "COOP isolates your browsing context from cross-origin popups, providing defense-in-depth "
            "against cross-origin window interaction issues."
        ),
        "rec_missing": (
            "Consider Cross-Origin-Opener-Policy: same-origin (or same-origin-allow-popups if "
            "OAuth/payment popups are required)."
        ),
        "rec_warning": "Review whether COOP can be tightened to same-origin or same-origin-allow-popups.",
    },
    "corp": {
        "title": "Cross-Origin-Resource-Policy (CORP)",
        "severity_missing": "info",
        "severity_warning": "info",
        "why": (
            "CORP lets a site declare which origins are permitted to embed its resources, "
            "reducing unintended cross-origin resource loading."
        ),
        "rec_missing": (
            "Evaluate setting Cross-Origin-Resource-Policy: same-origin or same-site on "
            "private or HTML/JSON responses."
        ),
        "rec_warning": (
            "Verify that Cross-Origin-Resource-Policy: cross-origin is intentional and limited "
            "to intentionally public static assets."
        ),
    },
}


def evaluate_rules(telemetry: Dict[str, Any]) -> List[Finding]:
    """Evaluate all defensive security rules against normalized scan telemetry."""
    findings: List[Finding] = []
    wasm = telemetry.get("wasmAnalysis") or {}
    tls = telemetry.get("tls") or {}
    dns = telemetry.get("dns") or {}
    final_url = str(telemetry.get("finalUrl") or "")
    is_https = bool(telemetry.get("isHttps", final_url.startswith("https://")))
    status_code = telemetry.get("statusCode")
    redirect_summary = wasm.get("redirectSummary") or {}

    # 1. HTTPS availability
    if is_https:
        findings.append(
            _make_finding(
                "https-enabled",
                "HTTPS Available & Active",
                "HTTPS",
                "pass",
                "Enabled",
                "Serving traffic over HTTPS encrypts data in transit between visitors and the origin.",
                f"Final analyzed URL used HTTPS ({final_url}, HTTP {status_code}).",
                "Maintain HTTPS everywhere and renew certificates automatically.",
                "High",
            )
        )
    else:
        findings.append(
            _make_finding(
                "https-missing",
                "Site Not Served Over HTTPS",
                "HTTPS",
                "critical",
                "Not Encrypted",
                "Responses delivered over plain HTTP can be observed or modified in transit.",
                f"Final analyzed URL used HTTP ({final_url}, HTTP {status_code}).",
                "Enable TLS/HTTPS with a valid certificate and redirect all HTTP traffic to HTTPS.",
                "High",
            )
        )

    # 2. HTTP -> HTTPS redirect behavior
    http_to_https = redirect_summary.get("httpRedirectsToHttps")
    if http_to_https is True:
        findings.append(
            _make_finding(
                "http-to-https-redirect",
                "HTTP Redirects to HTTPS",
                "Redirects",
                "pass",
                "Enforced",
                "Redirecting port 80 traffic to HTTPS helps visitors who type a bare domain arrive securely.",
                "Safe HTTP probe redirected cleanly to an https:// destination.",
                "Keep permanent (301/308) redirects from HTTP to HTTPS enabled.",
                "High",
            )
        )
    elif http_to_https is False:
        findings.append(
            _make_finding(
                "http-no-https-redirect",
                "HTTP Does Not Redirect to HTTPS",
                "Redirects",
                "high" if not is_https else "medium",
                "Needs Attention",
                "Visitors arriving over plain http:// may remain on an unencrypted connection instead of upgrading.",
                "Plain HTTP probe completed without redirecting to an https:// URL.",
                "Configure a 301 or 308 redirect from http:// to https:// at your edge or web server.",
                "High",
            )
        )
    else:
        findings.append(
            _make_finding(
                "http-redirect-unobserved",
                "HTTP Redirect Probe Inconclusive",
                "Redirects",
                "info",
                "Unobserved",
                "Port 80 did not respond within the probe timeout, so HTTP-to-HTTPS redirection could not be verified.",
                "No HTTP response returned from the plain HTTP redirect check (port 80 may be closed or filtered).",
                "Verify manually whether port 80 redirects users to HTTPS if visitors access it.",
                "Medium",
            )
        )

    # 3. TLS certificate & protocol analysis
    if is_https and tls.get("available"):
        authorized = bool(tls.get("authorized", False))
        protocol = str(tls.get("protocol") or "Unknown")
        days_remaining = tls.get("daysRemaining")
        auth_error = tls.get("authorizationError")
        issuer = str(tls.get("issuer") or "Unknown")

        if not authorized:
            findings.append(
                _make_finding(
                    "tls-cert-invalid",
                    "TLS Certificate Trust Validation Issue",
                    "TLS",
                    "critical",
                    "Invalid / Untrusted",
                    "Browsers show security warnings when a certificate is expired, self-signed, or mismatched.",
                    f"Certificate validation failed: {auth_error or 'unknown TLS error'} (Issuer: {issuer}).",
                    "Install a valid certificate signed by a trusted CA covering the exact hostname.",
                    "High",
                )
            )
        elif isinstance(days_remaining, (int, float)) and days_remaining < 0:
            findings.append(
                _make_finding(
                    "tls-cert-expired",
                    "TLS Certificate Expired",
                    "TLS",
                    "critical",
                    "Expired",
                    "Expired certificates break browser trust and prevent secure connections.",
                    f"Certificate expired {abs(int(days_remaining))} day(s) ago.",
                    "Renew and deploy a valid TLS certificate immediately.",
                    "High",
                )
            )
        elif isinstance(days_remaining, (int, float)) and days_remaining < 30:
            findings.append(
                _make_finding(
                    "tls-cert-expiring-soon",
                    "TLS Certificate Expiring Soon",
                    "TLS",
                    "medium",
                    "Expiring Soon",
                    "Certificates nearing expiration risk causing outages if automated renewal fails.",
                    f"Certificate expires in {int(days_remaining)} day(s) (Issuer: {issuer}).",
                    "Confirm automated renewal (e.g., ACME/Let's Encrypt) is healthy.",
                    "High",
                )
            )
        else:
            days_txt = f"{int(days_remaining)} days remaining" if isinstance(days_remaining, (int, float)) else "validity dates unavailable"
            findings.append(
                _make_finding(
                    "tls-cert-valid",
                    "TLS Certificate Valid",
                    "TLS",
                    "pass",
                    "Valid",
                    "A trusted, unexpired certificate confirms server identity and enables encrypted transit.",
                    f"Trusted certificate from {issuer} ({days_txt}).",
                    "Keep automated certificate renewal enabled.",
                    "High",
                )
            )

        if protocol in {"TLSv1", "TLSv1.1", "SSLv3"}:
            findings.append(
                _make_finding(
                    "tls-legacy-protocol",
                    f"Deprecated TLS Protocol Negotiated ({protocol})",
                    "TLS",
                    "high",
                    "Deprecated",
                    "Legacy TLS 1.0/1.1 protocols have known cryptographic weaknesses and are deprecated by browsers.",
                    f"Negotiated protocol: {protocol}.",
                    "Disable TLS 1.0 and TLS 1.1; require TLS 1.2 and prefer TLS 1.3.",
                    "High",
                )
            )
        elif protocol in {"TLSv1.2", "TLSv1.3"}:
            findings.append(
                _make_finding(
                    "tls-modern-protocol",
                    f"Modern TLS Protocol ({protocol})",
                    "TLS",
                    "pass",
                    "Strong",
                    "TLS 1.2 and TLS 1.3 provide modern transport encryption when paired with strong cipher suites.",
                    f"Negotiated protocol: {protocol}, cipher: {tls.get('cipher') or 'unavailable'}.",
                    "Continue supporting TLS 1.3 and modern TLS 1.2 cipher suites.",
                    "High",
                )
            )
    elif is_https:
        findings.append(
            _make_finding(
                "tls-inspection-unavailable",
                "TLS Certificate Metadata Unavailable",
                "TLS",
                "info",
                "Limited",
                "Low-level certificate fields could not be collected during this probe.",
                str(tls.get("error") or "TLS socket inspection did not complete."),
                "Check certificate details directly in your hosting dashboard or with openssl s_client.",
                "Low",
            )
        )

    # 4. Security headers (all 8 evaluated via Rust/WASM output)
    for h in wasm.get("securityHeaders") or []:
        key = str(h.get("key") or "")
        meta = HEADER_METADATA.get(key)
        if not meta:
            continue
        status = str(h.get("status") or "missing")
        value = h.get("value")
        notes = " ".join(str(n) for n in (h.get("notes") or []))
        if status == "good":
            findings.append(
                _make_finding(
                    f"header-{key}",
                    f"{meta['title']} Configured",
                    "HSTS" if key == "hsts" else ("CSP" if key == "csp" else "Headers"),
                    "pass",
                    "Configured",
                    meta["why"],
                    f"Observed: {value}" if value else notes,
                    "Maintain this header and periodically review its policy directives.",
                    "High",
                )
            )
        elif status == "warning":
            findings.append(
                _make_finding(
                    f"header-{key}",
                    f"{meta['title']} Needs Review",
                    "HSTS" if key == "hsts" else ("CSP" if key == "csp" else "Headers"),
                    meta["severity_warning"],
                    "Weak / Partial",
                    meta["why"],
                    f"Value: {value}. {notes}".strip(),
                    meta["rec_warning"],
                    "High",
                )
            )
        else:
            findings.append(
                _make_finding(
                    f"header-{key}",
                    f"{meta['title']} Missing",
                    "HSTS" if key == "hsts" else ("CSP" if key == "csp" else "Headers"),
                    meta["severity_missing"],
                    "Missing",
                    meta["why"],
                    notes or f"No {meta['title']} header observed in the analyzed response.",
                    meta["rec_missing"],
                    "High",
                )
            )

    # 5. Information disclosure
    disclosures = wasm.get("disclosures") or []
    versioned = [d for d in disclosures if d.get("hasVersion")]
    if versioned:
        names = ", ".join(f"{d.get('header')}: {d.get('value')}" for d in versioned[:4])
        findings.append(
            _make_finding(
                "info-disclosure-version",
                "Software Version Exposed in Response Headers",
                "Information Disclosure",
                "low",
                "Exposed",
                "Detailed version banners can help observers fingerprint software stacks and research known issues faster.",
                f"Observed versioned header(s): {names}",
                "Suppress or generalize Server, X-Powered-By, and generator version headers where practical.",
                "High",
            )
        )
    elif disclosures:
        names = ", ".join(f"{d.get('header')}: {d.get('value')}" for d in disclosures[:4])
        findings.append(
            _make_finding(
                "info-disclosure-hints",
                "Technology Metadata Headers Observed",
                "Information Disclosure",
                "info",
                "Informational",
                "Non-versioned headers (such as CDN or hosting markers) are often normal, though removing unnecessary runtime hints reduces metadata leakage.",
                f"Observed header(s): {names}",
                "Keep CDN headers required for operations; remove unnecessary framework headers like X-Powered-By.",
                "High",
            )
        )
    else:
        findings.append(
            _make_finding(
                "info-disclosure-minimal",
                "Minimal Header Information Disclosure",
                "Information Disclosure",
                "pass",
                "Clean",
                "No obvious server version or framework banner headers were exposed.",
                "Checked Server, X-Powered-By, X-AspNet-Version, X-Generator, and related headers.",
                "Continue avoiding verbose banner disclosure in production responses.",
                "High",
            )
        )

    # 6. Cookie security
    cookies = wasm.get("cookies") or []
    if not cookies:
        findings.append(
            _make_finding(
                "cookies-none",
                "No Set-Cookie Headers Observed",
                "Cookie Security",
                "pass",
                "None Observed",
                "No cookies were set on the unauthenticated landing response analyzed.",
                "Zero Set-Cookie headers returned by the initial response.",
                "If authenticated flows set cookies, verify Secure, HttpOnly, and SameSite attributes there.",
                "High",
            )
        )
    else:
        flagged = [c for c in cookies if c.get("status") == "warning"]
        if flagged:
            summary = "; ".join(
                f"{c.get('name')} ({', '.join(c.get('issues') or [])})" for c in flagged[:3]
            )
            missing_secure = any(not c.get("secure") for c in flagged)
            findings.append(
                _make_finding(
                    "cookies-missing-flags",
                    f"{len(flagged)} Cookie(s) Missing Recommended Attributes",
                    "Cookie Security",
                    "medium" if missing_secure else "low",
                    "Needs Review",
                    "Cookies lacking Secure may travel over unencrypted HTTP; cookies lacking HttpOnly can be accessed by client-side scripts.",
                    summary,
                    "Review whether each cookie should include Secure, HttpOnly, and an explicit SameSite attribute (Strict or Lax).",
                    "High",
                )
            )
        else:
            findings.append(
                _make_finding(
                    "cookies-hardened",
                    "Observed Cookies Include Recommended Attributes",
                    "Cookie Security",
                    "pass",
                    "Hardened",
                    "Setting Secure, HttpOnly, and SameSite reduces common cookie interception and CSRF risks.",
                    f"All {len(cookies)} observed cookie(s) passed attribute checks.",
                    "Maintain these flags across login and session cookies.",
                    "High",
                )
            )

    # 7. CORS observation
    cors = wasm.get("cors") or {}
    cors_status = str(cors.get("status") or "good")
    cors_notes = " ".join(str(n) for n in (cors.get("notes") or []))
    if cors_status == "warning":
        is_cred_wild = cors.get("allowOrigin") == "*" and bool(cors.get("allowCredentials"))
        findings.append(
            _make_finding(
                "cors-permissive",
                "Potentially Risky CORS Configuration Observed",
                "CORS",
                "high" if is_cred_wild else "low",
                "Potentially Risky",
                (
                    "Overly permissive CORS headers can allow unintended origins to read responses. "
                    "This is not proof of an exploitable vulnerability. Manual verification is recommended."
                ),
                cors_notes or f"Access-Control-Allow-Origin: {cors.get('allowOrigin')}",
                "Restrict Access-Control-Allow-Origin to explicit trusted origins unless the endpoint serves strictly public data.",
                "Medium",
            )
        )
    else:
        findings.append(
            _make_finding(
                "cors-ok",
                "No Overly Permissive CORS Observed",
                "CORS",
                "pass",
                "Safe / Default",
                "Strict cross-origin resource sharing defaults prevent unintended cross-origin reads.",
                cors_notes or "No wildcard or null Access-Control-Allow-Origin header observed.",
                "Verify API endpoints independently during authenticated reviews.",
                "Medium",
            )
        )

    # 8. Redirect chain anomalies
    if redirect_summary.get("hasDowngrade"):
        findings.append(
            _make_finding(
                "redirect-downgrade",
                "HTTPS → HTTP Protocol Downgrade in Redirect Chain",
                "Redirects",
                "high",
                "Downgrade Observed",
                "Redirecting from HTTPS back to HTTP exposes subsequent requests to plaintext transit.",
                " ".join(str(n) for n in (redirect_summary.get("notes") or [])),
                "Update redirect rules so all intermediate and final destinations stay on HTTPS.",
                "High",
            )
        )
    elif redirect_summary.get("isLongChain"):
        findings.append(
            _make_finding(
                "redirect-long-chain",
                "Multi-Hop Redirect Chain Detected",
                "Redirects",
                "low",
                "Long Chain",
                "Excessive redirect hops add latency and can obscure misconfigured redirect rules.",
                f"Observed {redirect_summary.get('hopCount', 0)} redirect hop(s).",
                "Consolidate redirects to point directly to the canonical HTTPS URL.",
                "High",
            )
        )

    # 9. Passive DNS posture (A / AAAA / SPF / DMARC hints from TXT)
    txt_records: List[str] = [str(r) for r in (dns.get("TXT") or [])]
    mx_records: List[str] = [str(r) for r in (dns.get("MX") or [])]
    has_spf = any("v=spf1" in r.lower() for r in txt_records)
    has_ipv6 = bool(dns.get("AAAA"))

    if mx_records and not has_spf:
        findings.append(
            _make_finding(
                "dns-no-spf",
                "No SPF TXT Record Observed on Domain With MX",
                "DNS",
                "info",
                "Not Observed",
                "SPF helps receiving mail servers verify which senders are authorized for a domain.",
                f"Observed {len(mx_records)} MX record(s) without an obvious v=spf1 TXT record on the queried host.",
                "If email is sent from this domain, confirm SPF and DMARC policies on the apex domain.",
                "Low",
            )
        )
    elif has_spf:
        findings.append(
            _make_finding(
                "dns-spf-present",
                "SPF Email Policy Record Present",
                "DNS",
                "pass",
                "Present",
                "SPF records help reduce unauthorized email spoofing from your domain.",
                "Observed a v=spf1 TXT record in public DNS.",
                "Periodically verify SPF include entries and pair with a DMARC policy.",
                "High",
            )
        )

    if dns.get("A") or has_ipv6:
        findings.append(
            _make_finding(
                "dns-resolution-ok",
                "Public DNS Records Resolvable",
                "DNS",
                "pass",
                "Resolved",
                "Passive DNS records confirm public addressability and help document the domain's surface.",
                f"A: {len(dns.get('A') or [])}, AAAA: {len(dns.get('AAAA') or [])}, NS: {len(dns.get('NS') or [])}, MX: {len(mx_records)}, TXT: {len(txt_records)}.",
                "Review public DNS entries regularly to remove stale CNAME or unused subdomain records.",
                "High",
            )
        )

    return findings
