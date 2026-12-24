"""Transparent, explainable 0–100 security posture scoring model.

Every point deduction or positive factor directly references an observed
finding—there is no hidden or opaque black-box score calculation.
"""

from __future__ import annotations

from typing import Any, Dict, List


# Explicit, human-auditable deductions keyed by finding ID
DEDUCTIONS: Dict[str, tuple[int, str]] = {
    "https-missing": (35, "Site is not served over HTTPS"),
    "tls-cert-invalid": (30, "TLS certificate failed trust validation"),
    "tls-cert-expired": (30, "TLS certificate is expired"),
    "tls-legacy-protocol": (20, "Deprecated TLS 1.0/1.1 protocol negotiated"),
    "redirect-downgrade": (15, "HTTPS → HTTP downgrade in redirect chain"),
    "http-no-https-redirect": (10, "Plain HTTP does not redirect to HTTPS"),
    "header-csp": (10, "Content-Security-Policy missing or relaxed"),
    "header-hsts": (10, "Strict-Transport-Security missing or weak"),
    "tls-cert-expiring-soon": (6, "TLS certificate expiring within 30 days"),
    "cookies-missing-flags": (6, "Cookies missing recommended security flags"),
    "cors-permissive": (6, "Potentially risky CORS configuration observed"),
    "header-xcto": (5, "X-Content-Type-Options missing or misconfigured"),
    "header-xfo": (5, "X-Frame-Options / frame-ancestors missing"),
    "info-disclosure-version": (4, "Software version exposed in headers"),
    "header-referrer-policy": (3, "Referrer-Policy missing or permissive"),
    "redirect-long-chain": (3, "Multi-hop redirect chain (3+ hops)"),
    "header-permissions-policy": (2, "Permissions-Policy not configured"),
    "header-coop": (2, "Cross-Origin-Opener-Policy not configured"),
    "header-corp": (2, "Cross-Origin-Resource-Policy not configured"),
}

# Positive highlights reported to explain what held the score up
POSITIVE_HIGHLIGHTS: Dict[str, str] = {
    "https-enabled": "HTTPS enabled",
    "tls-cert-valid": "Valid trusted TLS certificate",
    "tls-modern-protocol": "Modern TLS protocol negotiated",
    "http-to-https-redirect": "HTTP redirects cleanly to HTTPS",
    "header-hsts": "HSTS enabled",
    "header-csp": "CSP configured",
    "header-xcto": "X-Content-Type-Options nosniff set",
    "header-xfo": "Clickjacking protection configured",
    "cookies-hardened": "Observed cookies include Secure/HttpOnly/SameSite",
    "info-disclosure-minimal": "Minimal server header disclosure",
    "cors-ok": "No permissive CORS observed",
}


def get_risk_band(score: int) -> Dict[str, str]:
    """Map numeric 0–100 score to the documented ReconForge risk bands."""
    if score >= 85:
        return {"label": "Strong", "tone": "strong", "range": "85–100"}
    if score >= 70:
        return {"label": "Good", "tone": "good", "range": "70–84"}
    if score >= 40:
        return {"label": "Needs Attention", "tone": "warning", "range": "40–69"}
    return {"label": "High Risk", "tone": "critical", "range": "0–39"}


def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compute a transparent 0–100 score and explicit +/- factors list."""
    score = 100
    factors: List[Dict[str, Any]] = []

    for finding in findings:
        fid = str(finding.get("id") or "")
        severity = str(finding.get("severity") or "info")

        if severity == "pass":
            label = POSITIVE_HIGHLIGHTS.get(fid)
            if label:
                factors.append({
                    "direction": "positive",
                    "delta": 0,
                    "label": label,
                    "findingId": fid,
                })
            continue

        if fid in DEDUCTIONS:
            penalty, base_label = DEDUCTIONS[fid]
            # Scale partial/warning header & CORS penalties cleanly
            if fid == "header-csp" and severity == "low":
                penalty = 5
                base_label = "CSP present but includes relaxed directives"
            elif fid == "header-hsts" and severity == "low":
                penalty = 4
                base_label = "HSTS present with short max-age"
            elif fid == "cors-permissive" and severity == "high":
                penalty = 14
                base_label = "Wildcard CORS combined with credentials observed"
            elif fid == "http-no-https-redirect" and severity == "high":
                penalty = 15
            elif fid == "cookies-missing-flags" and severity == "low":
                penalty = 3
            elif fid == "header-referrer-policy" and severity == "info":
                penalty = 2

            score -= penalty
            factors.append({
                "direction": "negative",
                "delta": -penalty,
                "label": base_label,
                "findingId": fid,
            })

    bounded = max(0, min(100, int(round(score))))
    band = get_risk_band(bounded)

    # Sort negative factors by largest impact first, then positive highlights
    negatives = sorted(
        [f for f in factors if f["direction"] == "negative"],
        key=lambda x: x["delta"],
    )
    positives = [f for f in factors if f["direction"] == "positive"]

    return {
        "score": bounded,
        "baseScore": 100,
        "band": band["label"],
        "tone": band["tone"],
        "range": band["range"],
        "totalDeductions": sum(abs(f["delta"]) for f in negatives),
        "factors": positives[:6] + negatives[:8],
        "methodology": (
            "Starts at 100 and subtracts documented penalties for missing or weak "
            "defensive controls. Does not measure application-layer code defects or "
            "guarantee vulnerability absence."
        ),
    }
