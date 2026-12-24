"use client";

import Link from "next/link";
import { ArrowRight, CheckCircle2, FileText, Globe, Lock, Shield, Sparkles } from "lucide-react";
import { useScan } from "@/components/ScanContext";
import { Scanner } from "@/components/Scanner";
import { ScanProgress } from "@/components/ScanProgress";
import { SecurityScore } from "@/components/SecurityScore";
import { CategoryStatusGrid } from "@/components/CategoryStatusGrid";
import { ChartsPanel } from "@/components/ChartsPanel";
import { FindingCard } from "@/components/FindingCard";
import { PipelineBadge } from "@/components/PipelineBadge";

const CAPABILITIES = [
  {
    icon: Lock,
    title: "HTTPS & TLS Inspection",
    desc: "Checks certificate trust, expiration window, negotiated protocol (TLS 1.2/1.3), and HTTP-to-HTTPS redirect enforcement.",
  },
  {
    icon: Shield,
    title: "Security Headers & Cookies",
    desc: "Parses CSP, HSTS, XCTO, XFO, Referrer-Policy, Permissions-Policy, COOP, CORP, plus cookie flags in Rust/WebAssembly.",
  },
  {
    icon: Globe,
    title: "Passive DNS & Fingerprinting",
    desc: "Reads public A, AAAA, CNAME, MX, NS, and TXT records alongside probabilistic technology hints with confidence labels.",
  },
  {
    icon: Sparkles,
    title: "Explainable Python Scoring",
    desc: "Applies transparent defensive rules, Shannon-entropy header checks, and explicit +/- score factors in Python 3.12.",
  },
];

export default function HomePage() {
  const { result, stage } = useScan();

  return (
    <div className="space-y-6">
      <Scanner />
      <ScanProgress />

      {result && stage !== "normalizing" && stage !== "probing" && stage !== "analyzing" && stage !== "hashing" ? (
        <div className="space-y-5">
          {/* Active Target Header */}
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="min-w-0">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-sky-400">
                Completed Assessment
              </p>
              <h2 className="font-mono-tech break-all text-lg font-semibold text-[var(--text-primary)] sm:text-xl">
                {result.telemetry.target}
              </h2>
              <p className="mt-0.5 text-xs text-[var(--text-tertiary)]">
                HTTP {result.telemetry.statusCode} · {result.telemetry.responseTimeMs} ms response ·{" "}
                {result.telemetry.headers ? Object.keys(result.telemetry.headers).length : 0} headers analyzed
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <Link
                href="/scan"
                className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-3.5 py-2 text-xs font-medium text-[var(--text-primary)] hover:bg-[#1a2434]"
              >
                <span>All Findings ({result.analysis.findings.length})</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </Link>
              <Link
                href="/report"
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3.5 py-2 text-xs font-semibold text-[#06111c] hover:bg-sky-400"
              >
                <FileText className="h-3.5 w-3.5" />
                <span>Full Report</span>
              </Link>
            </div>
          </div>

          <SecurityScore score={result.analysis.score} />
          <CategoryStatusGrid categories={result.analysis.categories} />
          <ChartsPanel
            severityCounts={result.analysis.severityCounts}
            categories={result.analysis.categories}
            headerStats={result.analysis.headerStats}
          />

          {/* Pattern / anomaly observations from Python */}
          {result.analysis.patterns.length > 0 && (
            <section className="rf-card p-5">
              <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                Python Pattern &amp; Statistical Observations
              </h2>
              <div className="mt-3 grid gap-3 sm:grid-cols-2">
                {result.analysis.patterns.map((p, idx) => (
                  <div key={`${p.type}-${idx}`} className="rf-card-sub p-3.5 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <h3 className="font-semibold text-[var(--text-primary)]">{p.title}</h3>
                      <span className="font-mono-tech text-[10px] uppercase text-sky-400">
                        {p.type}
                      </span>
                    </div>
                    <p className="mt-1.5 leading-relaxed text-[var(--text-secondary)]">
                      {p.detail}
                    </p>
                  </div>
                ))}
              </div>
            </section>
          )}

          {/* Top Priority Findings */}
          <section className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                Priority Findings
              </h2>
              <Link href="/scan" className="text-xs font-medium text-sky-400 hover:text-sky-300">
                Explore all findings →
              </Link>
            </div>
            <div className="space-y-2.5">
              {result.analysis.findings.slice(0, 5).map((f, i) => (
                <FindingCard key={f.id} finding={f} defaultExpanded={i === 0} />
              ))}
            </div>
          </section>

          <PipelineBadge result={result} />
        </div>
      ) : stage === "idle" || stage === "error" ? (
        <div className="space-y-5">
          <section className="grid gap-3.5 sm:grid-cols-2 lg:grid-cols-4">
            {CAPABILITIES.map(({ icon: Icon, title, desc }) => (
              <div key={title} className="rf-card p-5">
                <Icon className="h-5 w-5 text-sky-400" />
                <h2 className="mt-3 text-sm font-semibold text-[var(--text-primary)]">{title}</h2>
                <p className="mt-1.5 text-xs leading-relaxed text-[var(--text-secondary)]">{desc}</p>
              </div>
            ))}
          </section>

          <section className="rf-card p-5 sm:p-6">
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">
              Built-In Defensive Guardrails
            </h2>
            <p className="mt-1 text-xs text-[var(--text-secondary)]">
              ReconForge only returns live measurements from the target you authorize. No synthetic or hardcoded results are ever shown.
            </p>
            <ul className="mt-4 grid gap-2.5 text-xs text-[var(--text-secondary)] sm:grid-cols-2 lg:grid-cols-3">
              {[
                "Blocks localhost, private RFC1918, link-local, and cloud metadata IPs",
                "DNS pinning prevents rebinding across validation and socket connect",
                "Manual redirect tracing (max 5 hops) re-validates every hop",
                "Strict 512 KB response-size cap and 8-second probe timeout",
                "Zero destructive probes, brute-force, or exploitation payloads",
                "Exportable Markdown, JSON, and printable PDF reports with SHA-256 digest",
              ].map((item) => (
                <li key={item} className="flex items-start gap-2">
                  <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </section>
        </div>
      ) : null}
    </div>
  );
}
