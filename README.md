# ReconForge

> **“Understand your attack surface before attackers do.”**

ReconForge is a defensive, permission-based web security reconnaissance and misconfiguration analysis platform built with **Rust → WebAssembly**, **Python 3.12**, **TypeScript**, **Next.js**, and **Tailwind CSS**, designed and deployed for **Vercel**.

> **Ethical Use Notice:** Only scan websites you own or have explicit permission to test. Automated assessments are not a penetration test and do not prove the absence or presence of every vulnerability.

---

## Features

1. **Strict Target Validation & SSRF Guard**
   - Normalizes domains and `http(s)` URLs on both client (Rust/WASM) and server (TypeScript + Rust/WASM).
   - Blocks `localhost`, `.local`, `.internal`, `.home.arpa`, private RFC 1918 ranges, CGNAT (`100.64.0.0/10`), link-local, cloud metadata (`169.254.169.254`, `fd00:ec2::254`), IPv4-mapped IPv6, credentials in URLs, and non-80/443 ports.
   - Pins resolved public IP addresses directly into the socket connection to defend against DNS rebinding.
2. **HTTPS & TLS Analysis** — Checks HTTPS reachability, HTTP → HTTPS redirection, certificate trust/expiration, issuer metadata, and negotiated protocol/cipher (`TLSv1.2`, `TLSv1.3`, flags deprecated `TLSv1.0/1.1`).
3. **Security Headers (Rust/WASM Parser)** — Evaluates all 8 key headers (`Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`) with plain-language explanations and recommendations.
4. **Information Disclosure** — Detects `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Generator`, proxy/CDN markers, and specific version leakage patterns.
5. **Passive DNS Records** — Queries public `A`, `AAAA`, `CNAME`, `MX`, `NS`, and `TXT` records without aggressive enumeration.
6. **Probabilistic Technology Fingerprinting** — Identifies frontend, backend, server, CDN, CMS, hosting, and analytics indicators with explicit `High` / `Medium` / `Low` confidence labels.
7. **Cookie Security Analysis** — Parses `Set-Cookie` headers and checks `Secure`, `HttpOnly`, `SameSite`, and `__Host-`/`__Secure-` prefix rules.
8. **Passive CORS Observation** — Flags potentially risky configurations (e.g., wildcard `*`, `null`, credentialed mismatches) while explicitly noting manual verification is required.
9. **Redirect Chain Analysis** — Traces up to 5 manually verified hops, detecting HTTPS → HTTP downgrades and long redirect chains.
10. **Transparent Security Score (0–100)** — Explains every positive signal and deduction (`0–39` High Risk, `40–69` Needs Attention, `70–84` Good, `85–100` Strong).
11. **Exportable Security Reports** — 9-section report with **Markdown**, **JSON**, **Print / Save PDF** (`@media print`), and a **Rust/WASM SHA-256 report integrity hash**.

---

## Architecture

```text
Browser (Next.js / React / TypeScript / Tailwind CSS)
  │
  ├── Stage 1: Rust/WASM (`public/wasm/reconforge_core.wasm`)
  │            URL normalization & domain parsing
  │
  ├── Stage 2: POST /api/scan  (Next.js Node.js Serverless Function)
  │            • Rate limiting & Zod validation
  │            • SSRF guard + DNS pinning + manual redirects (max 5 hops)
  │            • 512 KB response-size cap & 8s timeout
  │            • TLS cert inspection (`node:tls`) & passive DNS (`node:dns`)
  │            • Server-side Rust/WASM header, cookie, CORS, tech & SHA-256 analysis
  │
  ├── Stage 3: POST /api/analyze  (Vercel Python 3.12 Serverless Function)
  │            • `python/rules/security_rules.py` — defensive classification rules
  │            • `python/scoring/risk_scorer.py` — explainable 0–100 scoring model
  │            • `python/analyzer/report_analyzer.py` — executive summary & Shannon entropy patterns
  │
  └── Stage 4: Rust/WASM SHA-256 Integrity Digest
               Computes canonical SHA-256 hash over the completed assessment report
```

### Role of Each Language

| Layer | Technology | Responsibility |
| --- | --- | --- |
| **Core Parsing Engine** | **Rust → WebAssembly** (`rust/`) | Zero-dependency, compact (157 KB) WASM module for URL normalization, domain parsing, security-header parsing, cookie/CORS/redirect parsing, probabilistic fingerprinting, and FIPS 180-4 SHA-256 hashing. Runs identically in both Browser and Node.js. |
| **Analysis & Scoring** | **Python 3.12** (`python/`, `api/analyze.py`) | Pure-stdlib Vercel Python Serverless Function evaluating defensive rules, computing transparent `+`/`-` risk scores, calculating Shannon-entropy header statistics, detecting configuration asymmetries, and generating executive summaries. |
| **Web App & Orchestrator** | **TypeScript / Next.js 15 / React 19 / Tailwind CSS** | Responsive obsidian-dark cybersecurity UI, SSRF-guarded network probing (`node:http`/`https`/`tls`/`dns`), charts, findings explorer, and report exporter. |

---

## Repository Structure

```text
reconforge/
├── api/
│   └── analyze.py              # Vercel Python 3.12 serverless endpoint (/api/analyze)
├── app/
│   ├── api/scan/route.ts       # SSRF-guarded probe + TLS + DNS + Rust/WASM endpoint (/api/scan)
│   ├── scan/page.tsx           # Findings explorer & technical telemetry page
│   ├── report/page.tsx         # 9-section printable/exportable security report
│   ├── globals.css             # Theme tokens & @media print styles
│   ├── layout.tsx              # Fonts, ScanProvider, Header, Footer
│   └── page.tsx                # Main scanner dashboard
├── components/                 # Modular React components (Scanner, Score, Charts, Cards, etc.)
├── lib/
│   ├── security/               # SSRF guard, pinned HTTP probe, TLS inspector, DNS, rate limit
│   ├── validation/             # Zod schema & target normalizer
│   ├── wasm/                   # Universal Browser + Node.js Rust/WASM loader
│   ├── report/                 # Markdown & file download helpers
│   └── types/                  # Strict TypeScript interfaces
├── python/
│   ├── analyzer/               # Executive summary, rollups, Shannon entropy & pattern checks
│   ├── rules/                  # Defensive rule catalog
│   ├── scoring/                # Transparent 0–100 score calculator
│   └── tests/                  # pytest test suite
├── rust/
│   ├── Cargo.toml
│   └── src/                    # Zero-dep Rust modules compiled to WASM
├── public/wasm/
│   └── reconforge_core.wasm    # Release WASM binary
├── scripts/
│   ├── build-wasm.sh           # Reproducible Rust -> WASM build script
│   └── dev_python_api.py       # Local dev HTTP wrapper for api/analyze.py
└── tests/                      # Vitest suites (SSRF, validation, live WASM integration)
```

---

## Security Model of ReconForge Itself

- **Self-Hardened Headers:** Serves CSP (`'wasm-unsafe-eval'` for WASM, `object-src 'none'`, `frame-ancestors 'none'`), HSTS (`max-age=63072000; includeSubDomains; preload`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `COOP`, and `CORP`.
- **SSRF & DNS Rebinding Protection:** All resolved `A`/`AAAA` records are checked against comprehensive IPv4 and IPv6 blocklists before connecting, and the TCP socket is pinned to the validated IP.
- **No Arbitrary Ports or Protocols:** Only `http://` and `https://` on ports `80`/`443`.
- **Abuse Controls:** Bounded per-IP sliding-window rate limiting, 512 KB response-size limit, 8s probe timeout, and max 5 redirect hops.
- **No Secrets in Frontend:** Zero API keys or credentials required or exposed.

---

## Local Development

```bash
# 1. Install JS dependencies
npm install

# 2. (Optional) Rebuild Rust -> WebAssembly binary
rustup target add wasm32-unknown-unknown
npm run build:wasm

# 3. Start local Python analyzer (Terminal 1)
python3 scripts/dev_python_api.py

# 4. Start Next.js dev server pointing to local Python analyzer (Terminal 2)
PY_ANALYZE_URL=http://127.0.0.1:8001/api/analyze npm run dev
```

---

## Testing

```bash
# Rust unit & pipeline tests
cargo check --manifest-path rust/Cargo.toml
cargo test --manifest-path rust/Cargo.toml

# Python rules, scoring & entropy tests
pytest -v

# TypeScript lint, typecheck, unit/WASM tests & production build
npm run lint
npm run typecheck
npm test
npm run build
```

---

## Deployment on Vercel

ReconForge deploys as a single Vercel project combining:
- **Next.js App Router** (SSR/static pages + `app/api/scan/route.ts` with `outputFileTracingIncludes` bundling `public/wasm/reconforge_core.wasm`)
- **Python 3.12 Serverless Function** (`api/analyze.py` with zero external pip dependencies)

No environment variables are required for the MVP.

---

## Limitations

- Analyzes only the single requested URL (does not crawl authenticated pages or execute JavaScript).
- Cannot detect server-side code vulnerabilities, SQL injection, broken access control, or business-logic flaws.
- Missing security headers do not prove exploitability; they indicate opportunities to improve defense-in-depth.
- In-memory rate limiting is per serverless instance; multi-region strict quotas should be paired with Vercel Firewall or Redis.
- Technology fingerprinting is probabilistic.

---

## Future Roadmap

- Authenticated accounts & saved scan history
- Scheduled posture monitoring & change alerts
- Distributed rate limiting via Redis / Vercel Firewall
- Team dashboards & webhook / CI/CD integration
- Server-rendered PDF archive exports
