"""Executive summary generation, category rollup, and lightweight pattern/anomaly analysis."""

from __future__ import annotations

import math
import time
from collections import Counter
from typing import Any, Dict, List

from python.rules.security_rules import evaluate_rules
from python.scoring.risk_scorer import compute_score


STANDARD_LIMITATIONS: List[str] = [
    "This automated assessment inspects only publicly returned HTTP responses, TLS handshake metadata, and standard DNS records for the single requested URL.",
    "It does not crawl authenticated routes, execute JavaScript, inspect source code, test business logic, or perform active vulnerability exploitation.",
    "Missing security headers reduce defense-in-depth but do not by themselves prove that a website is exploitable.",
    "Technology fingerprinting is probabilistic and relies on publicly observable headers and HTML markers.",
    "Rate limiting, WAF rules, or CDN edge behavior may alter responses compared to direct origin behavior.",
]

ETHICAL_DISCLAIMER = (
    "This automated assessment is not a penetration test and does not prove the "
    "absence or presence of every vulnerability. Only scan websites you own or "
    "have explicit permission to test."
)


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy (bits/char) for header diversity/policy complexity hints."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(
        -sum((c / length) * math.log2(c / length) for c in counts.values()),
        3,
    )


def _category_status_rollup(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    tracked_order = [
        "HTTPS",
        "TLS",
        "HSTS",
        "CSP",
        "Headers",
        "Cookie Security",
        "CORS",
        "Information Disclosure",
        "Redirects",
        "DNS",
    ]
    sev_rank = {"pass": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
    by_cat: Dict[str, List[Dict[str, Any]]] = {c: [] for c in tracked_order}
    for f in findings:
        cat = str(f.get("category") or "Other")
        by_cat.setdefault(cat, []).append(f)

    rollup: List[Dict[str, Any]] = []
    for cat in tracked_order:
        items = by_cat.get(cat, [])
        if not items:
            continue
        worst = max(items, key=lambda x: sev_rank.get(str(x.get("severity")), 0))
        worst_sev = str(worst.get("severity"))
        if worst_sev in {"critical", "high"}:
            status = "critical"
        elif worst_sev in {"medium", "low"}:
            status = "warning"
        elif worst_sev == "info":
            status = "info"
        else:
            status = "good"
        rollup.append({
            "category": cat,
            "status": status,
            "worstSeverity": worst_sev,
            "totalChecks": len(items),
            "passedChecks": sum(1 for i in items if i.get("severity") == "pass"),
            "issueChecks": sum(1 for i in items if i.get("severity") in {"critical", "high", "medium", "low"}),
        })
    return rollup


def _detect_patterns(telemetry: Dict[str, Any], findings: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    """Lightweight statistical and configuration-pattern observations."""
    patterns: List[Dict[str, str]] = []
    wasm = telemetry.get("wasmAnalysis") or {}
    headers = wasm.get("securityHeaders") or []
    raw_headers = telemetry.get("headers") or {}

    good_headers = sum(1 for h in headers if h.get("status") == "good")
    total_headers = max(1, len(headers))
    ratio = good_headers / total_headers

    h_map = {h.get("key"): h for h in headers}
    if h_map.get("hsts", {}).get("status") == "good" and h_map.get("csp", {}).get("status") == "missing":
        patterns.append({
            "type": "asymmetry",
            "title": "Transport Hardened, Client-Side Policy Missing",
            "detail": (
                "HSTS is strongly configured, while Content-Security-Policy is absent. "
                "Transport encryption is solid, leaving client-side script restrictions as the main header gap."
            ),
        })

    csp_val = str(h_map.get("csp", {}).get("value") or "")
    if csp_val:
        ent = shannon_entropy(csp_val)
        if ent < 3.6 and len(csp_val) < 40:
            patterns.append({
                "type": "statistical",
                "title": "Minimal CSP Entropy Observed",
                "detail": (
                    f"CSP policy has low entropy ({ent} bits/char, {len(csp_val)} chars), "
                    "which often indicates a minimal or single-directive policy."
                ),
            })

    if ratio >= 0.75:
        patterns.append({
            "type": "posture",
            "title": "Strong Security-Header Density",
            "detail": f"{good_headers}/{total_headers} tracked security headers are in a good state.",
        })
    elif ratio <= 0.25:
        patterns.append({
            "type": "posture",
            "title": "Sparse Security-Header Baseline",
            "detail": (
                f"Only {good_headers}/{total_headers} tracked security headers are configured in a good state. "
                "Applying a baseline header template can quickly raise defense-in-depth."
            ),
        })

    header_blob = "\n".join(f"{k}:{v}" for k, v in sorted(raw_headers.items()))
    blob_entropy = shannon_entropy(header_blob)
    if header_blob:
        patterns.append({
            "type": "telemetry",
            "title": "Response Header Profile",
            "detail": (
                f"Analyzed {len(raw_headers)} public HTTP header(s) with Shannon entropy "
                f"{blob_entropy} bits/char."
            ),
        })

    if any(f.get("id") == "cookies-missing-flags" for f in findings) and telemetry.get("isHttps"):
        patterns.append({
            "type": "consistency",
            "title": "HTTPS Active With Unflagged Cookie(s)",
            "detail": (
                "The target serves HTTPS, yet at least one returned cookie omits recommended "
                "attributes such as Secure, HttpOnly, or SameSite."
            ),
        })

    return patterns


def analyze_scan_telemetry(telemetry: Dict[str, Any]) -> Dict[str, Any]:
    """Run the complete Python rule evaluation, scoring, and report analysis pipeline."""
    start = time.perf_counter()

    if not isinstance(telemetry, dict):
        raise ValueError("Telemetry payload must be a JSON object.")

    target = str(telemetry.get("target") or "").strip()
    if not target:
        raise ValueError("Missing required 'target' field in telemetry payload.")

    findings = evaluate_rules(telemetry)
    scoring = compute_score(findings)
    categories = _category_status_rollup(findings)
    patterns = _detect_patterns(telemetry, findings)

    severity_counts = {
        "critical": sum(1 for f in findings if f.get("severity") == "critical"),
        "high": sum(1 for f in findings if f.get("severity") == "high"),
        "medium": sum(1 for f in findings if f.get("severity") == "medium"),
        "low": sum(1 for f in findings if f.get("severity") == "low"),
        "info": sum(1 for f in findings if f.get("severity") == "info"),
        "pass": sum(1 for f in findings if f.get("severity") == "pass"),
    }

    actionable = severity_counts["critical"] + severity_counts["high"] + severity_counts["medium"] + severity_counts["low"]
    wasm_headers = (telemetry.get("wasmAnalysis") or {}).get("securityHeaders") or []
    headers_good = sum(1 for h in wasm_headers if h.get("status") == "good")
    headers_warning = sum(1 for h in wasm_headers if h.get("status") == "warning")
    headers_missing = sum(1 for h in wasm_headers if h.get("status") == "missing")

    # Sort findings by severity priority for readability
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "pass": 5}
    findings_sorted = sorted(findings, key=lambda f: (order.get(str(f.get("severity")), 9), str(f.get("title"))))

    top_issues = [f["title"] for f in findings_sorted if f["severity"] in {"critical", "high", "medium"}][:3]
    if top_issues:
        summary_focus = f" Key areas to review: {', '.join(top_issues)}."
    else:
        summary_focus = " No high or medium configuration gaps were identified in the analyzed response."

    executive_summary = (
        f"ReconForge completed a passive, non-destructive reconnaissance assessment of {target} "
        f"and calculated a transparent security posture score of {scoring['score']}/100 ({scoring['band']}). "
        f"Out of {len(findings)} evaluated checks, {severity_counts['pass']} passed, {actionable} flagged "
        f"items worth reviewing ({severity_counts['critical']} critical, {severity_counts['high']} high, "
        f"{severity_counts['medium']} medium, {severity_counts['low']} low), and {severity_counts['info']} "
        f"were informational.{summary_focus}"
    )

    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)

    return {
        "engine": "python-3.12-rules-1.0",
        "analysisDurationMs": elapsed_ms,
        "target": target,
        "score": scoring,
        "executiveSummary": executive_summary,
        "findings": findings_sorted,
        "severityCounts": severity_counts,
        "headerStats": {
            "good": headers_good,
            "warning": headers_warning,
            "missing": headers_missing,
            "total": len(wasm_headers),
        },
        "categories": categories,
        "patterns": patterns,
        "limitations": STANDARD_LIMITATIONS,
        "disclaimer": ETHICAL_DISCLAIMER,
    }
