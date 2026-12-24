"use client";

import { Download, FileCode2, Printer, ShieldAlert } from "lucide-react";
import type { CompleteScanResult } from "@/lib/types/scan";
import { buildMarkdownReport, triggerFileDownload } from "@/lib/report/export";

export function ReportView({ result }: { result: CompleteScanResult }) {
  const { telemetry, analysis, pipeline } = result;
  const safeSlug = telemetry.hostname.replace(/[^a-z0-9.-]/gi, "_");

  const handleDownloadMarkdown = () => {
    const md = buildMarkdownReport(result);
    triggerFileDownload(md, `reconforge-${safeSlug}.md`, "text/markdown;charset=utf-8");
  };

  const handleDownloadJson = () => {
    const json = JSON.stringify(result, null, 2);
    triggerFileDownload(json, `reconforge-${safeSlug}.json`, "application/json;charset=utf-8");
  };

  const handlePrint = () => {
    window.print();
  };

  return (
    <div className="space-y-5">
      <div className="no-print flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-xl font-semibold text-[var(--text-primary)]">
            Security Assessment Report
          </h1>
          <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
            Generated from live non-destructive reconnaissance telemetry.
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={handleDownloadMarkdown}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-3 py-2 text-xs font-medium text-[var(--text-primary)] hover:bg-[#1a2434]"
          >
            <Download className="h-3.5 w-3.5 text-sky-400" />
            <span>Markdown</span>
          </button>
          <button
            type="button"
            onClick={handleDownloadJson}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-3 py-2 text-xs font-medium text-[var(--text-primary)] hover:bg-[#1a2434]"
          >
            <FileCode2 className="h-3.5 w-3.5 text-emerald-400" />
            <span>JSON</span>
          </button>
          <button
            type="button"
            onClick={handlePrint}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3 py-2 text-xs font-semibold text-[#06111c] hover:bg-sky-400"
          >
            <Printer className="h-3.5 w-3.5" />
            <span>Print / PDF</span>
          </button>
        </div>
      </div>

      <article className="print-report rf-card space-y-6 p-5 sm:p-8">
        {/* 1. Target & 2. Scan Timestamp & 3. Overall Score */}
        <header className="print-avoid-break flex flex-col gap-4 border-b border-[var(--border-subtle)] pb-5 sm:flex-row sm:items-start sm:justify-between">
          <div className="min-w-0 space-y-1.5">
            <p className="text-xs font-semibold uppercase tracking-widest text-sky-400">
              ReconForge Assessment
            </p>
            <h2 className="font-mono-tech break-all text-xl font-semibold text-[var(--text-primary)] sm:text-2xl">
              {telemetry.target}
            </h2>
            <p className="text-xs text-[var(--text-secondary)]">
              Final URL: <span className="font-mono-tech break-all">{telemetry.finalUrl}</span>
            </p>
            <p className="font-mono-tech text-xs text-[var(--text-tertiary)]">
              Scan Timestamp: {telemetry.scannedAt}
            </p>
            <p className="font-mono-tech break-all text-[11px] text-[var(--text-tertiary)]">
              Digest (Rust/WASM SHA-256): {pipeline.reportDigestSha256}
            </p>
          </div>

          <div className="rf-card-sub shrink-0 px-5 py-3 text-center">
            <p className="text-[11px] uppercase tracking-wider text-[var(--text-tertiary)]">
              Overall Score
            </p>
            <p className="font-mono-tech tabular-nums mt-0.5 text-3xl font-semibold text-[var(--text-primary)]">
              {analysis.score.score}
              <span className="text-sm font-normal text-[var(--text-tertiary)]">/100</span>
            </p>
            <p className="mt-0.5 text-xs font-medium text-sky-400">{analysis.score.band}</p>
          </div>
        </header>

        {/* 4. Executive Summary */}
        <section className="print-avoid-break space-y-2">
          <h3 className="text-sm font-semibold uppercase tracking-wider text-[var(--text-primary)]">
            Executive Summary
          </h3>
          <p className="text-sm leading-relaxed text-[var(--text-secondary)]">
            {analysis.executiveSummary}
          </p>
          <div className="grid gap-2 pt-2 sm:grid-cols-2">
            {analysis.score.factors.map((f) => (
              <div
                key={`${f.direction}-${f.findingId}`}
                className="rf-card-sub flex items-center justify-between gap-2 px-3 py-2 text-xs"
              >
                <span className="min-w-0 break-words text-[var(--text-secondary)]">{f.label}</span>
                <span
                  className={`font-mono-tech tabular-nums shrink-0 font-semibold ${
                    f.direction === "positive" ? "text-emerald-400" : "text-amber-400"
                  }`}
                >
                  {f.direction === "positive" ? "PASS" : f.delta}
                </span>
              </div>
            ))}
          </div>
        </section>

        {/* 5. Findings, 6. Evidence, 7. Recommendations */}
        <section className="space-y-3">
          <h3 className="text-sm font-semibold uppercase tracking-wider text-[var(--text-primary)]">
            Findings, Evidence &amp; Recommendations ({analysis.findings.length})
          </h3>
          <div className="space-y-3">
            {analysis.findings.map((f) => (
              <div key={f.id} className="print-avoid-break rf-card-sub space-y-2 p-4 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h4 className="font-semibold text-[var(--text-primary)]">{f.title}</h4>
                  <span className="font-mono-tech rounded border border-[var(--border-strong)] px-2 py-0.5 text-[10px] uppercase">
                    {f.severity} · {f.category}
                  </span>
                </div>
                <p className="text-[var(--text-secondary)]">
                  <strong className="text-[var(--text-primary)]">Why it matters:</strong>{" "}
                  {f.whyItMatters}
                </p>
                <p className="font-mono-tech break-words rounded border border-[var(--border-subtle)] bg-[#080c12] p-2 text-[11px] text-sky-200/90">
                  Evidence: {f.evidence}
                </p>
                <p className="text-[var(--text-secondary)]">
                  <strong className="text-[var(--text-primary)]">Recommendation:</strong>{" "}
                  {f.recommendation}
                </p>
              </div>
            ))}
          </div>
        </section>

        {/* 8. Limitations */}
        <section className="print-avoid-break space-y-2 border-t border-[var(--border-subtle)] pt-5">
          <h3 className="text-sm font-semibold uppercase tracking-wider text-[var(--text-primary)]">
            Limitations
          </h3>
          <ul className="list-disc space-y-1.5 pl-5 text-xs leading-relaxed text-[var(--text-secondary)]">
            {analysis.limitations.map((lim, i) => (
              <li key={i}>{lim}</li>
            ))}
          </ul>
        </section>

        {/* 9. Ethical-use disclaimer */}
        <section className="print-avoid-break rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-xs leading-relaxed text-amber-100">
          <div className="flex items-start gap-2.5">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
            <div>
              <p className="font-semibold text-amber-200">Ethical-Use Disclaimer</p>
              <p className="mt-1">{analysis.disclaimer}</p>
            </div>
          </div>
        </section>
      </article>
    </div>
  );
}
