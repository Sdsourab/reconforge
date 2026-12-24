"""Vercel Python 3.12 Serverless Function: POST /api/analyze

Runs ReconForge's pure-Python defensive security rules, explainable risk scoring,
and statistical/pattern report analyzer with zero third-party dependencies.
"""

from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler
from typing import Any

# Ensure repo root is importable on both Vercel Python runtime and local scripts
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from python.analyzer.report_analyzer import analyze_scan_telemetry  # noqa: E402

MAX_REQUEST_BYTES = 512 * 1024  # 512 KB cap


def _send_json(req: BaseHTTPRequestHandler, status: int, payload: Any) -> None:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    req.send_response(status)
    req.send_header("Content-Type", "application/json; charset=utf-8")
    req.send_header("Content-Length", str(len(body)))
    req.send_header("Cache-Control", "no-store")
    req.send_header("X-Content-Type-Options", "nosniff")
    req.send_header("X-ReconForge-Engine", "python-3.12")
    req.end_headers()
    req.wfile.write(body)


class handler(BaseHTTPRequestHandler):
    """Vercel-compatible HTTP request handler for /api/analyze."""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Suppress verbose default stderr logging of request details
        return

    def do_GET(self) -> None:  # noqa: N802
        _send_json(
            self,
            200,
            {
                "status": "ok",
                "service": "reconforge-python-analyzer",
                "engine": "python-3.12-rules-1.0",
                "pythonVersion": sys.version.split()[0],
            },
        )

    def do_POST(self) -> None:  # noqa: N802
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            _send_json(self, 400, {"error": "Missing Content-Length header."})
            return

        try:
            content_length = int(raw_len)
        except ValueError:
            _send_json(self, 400, {"error": "Invalid Content-Length header."})
            return

        if content_length <= 0 or content_length > MAX_REQUEST_BYTES:
            _send_json(
                self,
                413 if content_length > MAX_REQUEST_BYTES else 400,
                {"error": "Request payload size out of allowed bounds."},
            )
            return

        raw_body = self.rfile.read(content_length)
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            _send_json(self, 400, {"error": "Request body must be valid UTF-8 JSON."})
            return

        try:
            result = analyze_scan_telemetry(payload)
            result["pythonVersion"] = sys.version.split()[0]
        except ValueError as exc:
            _send_json(self, 400, {"error": str(exc)})
            return
        except Exception:
            _send_json(self, 500, {"error": "Internal analysis error."})
            return

        _send_json(self, 200, result)
