#!/usr/bin/env python3
"""Optional local dev HTTP server exposing api/analyze.py on port 8001."""

from __future__ import annotations

import os
import sys
from http.server import ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from api.analyze import handler  # noqa: E402


def main() -> None:
    port = int(os.environ.get("PY_PORT", "8001"))
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    print(f"ReconForge Python analyzer listening on http://127.0.0.1:{port}/api/analyze")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()


if __name__ == "__main__":
    main()
