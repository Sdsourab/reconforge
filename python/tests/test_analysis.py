"""Pytest suite for ReconForge Python rules, scoring, and report analysis."""

from __future__ import annotations

import pytest

from python.analyzer.report_analyzer import analyze_scan_telemetry, shannon_entropy
from python.scoring.risk_scorer import get_risk_band


def _sample_telemetry(**overrides):
    base = {
        "target": "https://example.org",
        "finalUrl": "https://example.org/",
        "isHttps": True,
        "statusCode": 200,
        "headers": {
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
            "referrer-policy": "strict-origin-when-cross-origin",
        },
        "tls": {
            "available": True,
            "authorized": True,
            "protocol": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "issuer": "Example CA",
            "daysRemaining": 75,
        },
        "dns": {
            "A": ["93.184.216.34"],
            "AAAA": [],
            "CNAME": [],
            "MX": ["mail.example.org"],
            "NS": ["ns1.example.org"],
            "TXT": ["v=spf1 include:_spf.example.org ~all"],
        },
        "wasmAnalysis": {
            "engine": "rust-wasm-1.0",
            "securityHeaders": [
                {"key": "csp", "name": "Content-Security-Policy", "present": False, "value": None, "status": "missing", "notes": ["Missing"]},
                {"key": "hsts", "name": "Strict-Transport-Security", "present": True, "value": "max-age=31536000; includeSubDomains", "status": "good", "notes": ["Strong"]},
                {"key": "xcto", "name": "X-Content-Type-Options", "present": True, "value": "nosniff", "status": "good", "notes": ["OK"]},
                {"key": "xfo", "name": "X-Frame-Options", "present": True, "value": "DENY", "status": "good", "notes": ["OK"]},
                {"key": "referrer-policy", "name": "Referrer-Policy", "present": True, "value": "strict-origin-when-cross-origin", "status": "good", "notes": ["OK"]},
                {"key": "permissions-policy", "name": "Permissions-Policy", "present": False, "value": None, "status": "missing", "notes": ["Missing"]},
                {"key": "coop", "name": "Cross-Origin-Opener-Policy", "present": False, "value": None, "status": "missing", "notes": ["Missing"]},
                {"key": "corp", "name": "Cross-Origin-Resource-Policy", "present": False, "value": None, "status": "missing", "notes": ["Missing"]},
            ],
            "disclosures": [{"header": "server", "value": "nginx/1.24.0", "hasVersion": True}],
            "cookies": [{"name": "session", "secure": False, "httpOnly": True, "status": "warning", "issues": ["Cookie missing Secure attribute"]}],
            "cors": {"allowOrigin": "*", "allowCredentials": False, "status": "warning", "notes": ["Wildcard"]},
            "technologies": [{"name": "nginx", "category": "Server", "confidence": "High", "evidence": "Server header"}],
            "redirectSummary": {"hopCount": 1, "httpRedirectsToHttps": True, "hasDowngrade": False, "isLongChain": False, "notes": []},
        },
    }
    base.update(overrides)
    return base


def test_risk_bands():
    assert get_risk_band(95)["label"] == "Strong"
    assert get_risk_band(85)["label"] == "Strong"
    assert get_risk_band(78)["label"] == "Good"
    assert get_risk_band(55)["label"] == "Needs Attention"
    assert get_risk_band(20)["label"] == "High Risk"


def test_analysis_pipeline_scores_and_explains():
    result = analyze_scan_telemetry(_sample_telemetry())
    score = result["score"]
    assert 0 <= score["score"] <= 100
    assert score["band"] in {"Strong", "Good", "Needs Attention", "High Risk"}
    assert any(f["direction"] == "positive" for f in score["factors"])
    assert any(f["direction"] == "negative" for f in score["factors"])
    assert "not a penetration test" in result["disclaimer"]
    assert any(p["type"] == "asymmetry" for p in result["patterns"])
    assert any(f["id"] == "cors-permissive" for f in result["findings"])
    assert "Manual verification" in next(
        f["whyItMatters"] for f in result["findings"] if f["id"] == "cors-permissive"
    )


def test_insecure_http_and_expired_cert_drop_score():
    bad = _sample_telemetry(
        finalUrl="http://example.org/",
        isHttps=False,
        tls={"available": True, "authorized": False, "protocol": "TLSv1.0", "daysRemaining": -5, "authorizationError": "CERT_HAS_EXPIRED"},
    )
    bad["wasmAnalysis"]["redirectSummary"] = {"hopCount": 3, "httpRedirectsToHttps": False, "hasDowngrade": True, "isLongChain": True, "notes": ["Downgrade"]}
    result = analyze_scan_telemetry(bad)
    assert result["score"]["score"] < 40
    assert result["score"]["band"] == "High Risk"
    assert result["severityCounts"]["critical"] >= 1


def test_shannon_entropy_behavior():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") == 2.0


def test_invalid_payload_raises_value_error():
    with pytest.raises(ValueError):
        analyze_scan_telemetry({})
    with pytest.raises(ValueError):
        analyze_scan_telemetry("not-a-dict")  # type: ignore[arg-type]
