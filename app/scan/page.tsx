"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import { Filter, Search, ShieldCheck } from "lucide-react";
import { useScan } from "@/components/ScanContext";
import { Scanner } from "@/components/Scanner";
import { ScanProgress } from "@/components/ScanProgress";
import { FindingCard } from "@/components/FindingCard";
import { TechnicalDetails } from "@/components/TechnicalDetails";
import type { Severity } from "@/lib/types/scan";

const SEVERITY_FILTERS: Array<{ key: "all" | Severity; label: string }> = [
  { key: "all", label: "All" },
  { key: "critical", label: "Critical" },
  { key: "high", label: "High" },
  { key: "medium", label: "Medium" },
  { key: "low", label: "Low" },
  { key: "info", label: "Info" },
  { key: "pass", label: "Pass" },
];

export default function ScanFindingsPage() {
  const { result } = useScan();
  const [severityFilter, setSeverityFilter] = useState<"all" | Severity>("all");
  const [query, setQuery] = useState("");
  const [tab, setTab] = useState<"findings" | "details">("findings");

  const filteredFindings = useMemo(() => {
    if (!result) return [];
    const q = query.trim().toLowerCase();
    return result.analysis.findings.filter((f) => {
      if (severityFilter !== "all" && f.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        f.title.toLowerCase().includes(q) ||
        f.category.toLowerCase().includes(q) ||
        f.evidence.toLowerCase().includes(q) ||
        f.whyItMatters.toLowerCase().includes(q)
      );
    });
  }, [result, severityFilter, query]);

  return (
    <div className="space-y-5">
      <div className="flex flex-col gap-1">
        <h1 className="text-xl font-semibold text-[var(--text-primary)]">
          Findings &amp; Technical Telemetry
        </h1>
        <p className="text-xs text-[var(--text-secondary)]">
          Inspect evidence, security rationale, recommendations, DNS records, TLS details, cookies, CORS, and redirect chains.
        </p>
      </div>

      <Scanner compact />
      <ScanProgress />

      {!result ? (
        <section className="rf-card flex flex-col items-center justify-center px-6 py-12 text-center">
          <ShieldCheck className="h-8 w-8 text-sky-400" />
          <h2 className="mt-3 text-base font-semibold text-[var(--text-primary)]">
            No Active Scan Yet
          </h2>
          <p className="mt-1 max-w-md text-xs leading-relaxed text-[var(--text-secondary)]">
            Enter an authorized domain or URL above to run a real passive reconnaissance scan. Findings and technical telemetry will appear here immediately.
          </p>
          <Link
            href="/"
            className="mt-4 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-4 py-2 text-xs font-medium text-[var(--text-primary)] hover:bg-[#1a2434]"
          >
            Back to Overview
          </Link>
        </section>
      ) : (
        <div className="space-y-4">
          {/* Sub-navigation Tabs */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="inline-flex rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-1">
              <button
                type="button"
                onClick={() => setTab("findings")}
                className={`rounded-lg px-3.5 py-1.5 text-xs font-medium transition-colors ${
                  tab === "findings"
                    ? "bg-sky-500/15 text-sky-300 border border-sky-500/30"
                    : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                }`}
              >
                Findings ({result.analysis.findings.length})
              </button>
              <button
                type="button"
                onClick={() => setTab("details")}
                className={`rounded-lg px-3.5 py-1.5 text-xs font-medium transition-colors ${
                  tab === "details"
                    ? "bg-sky-500/15 text-sky-300 border border-sky-500/30"
                    : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                }`}
              >
                TLS, DNS, Cookies &amp; Redirects
              </button>
            </div>
            <span className="font-mono-tech text-xs text-[var(--text-tertiary)] break-all">
              {result.telemetry.target}
            </span>
          </div>

          {tab === "findings" ? (
            <div className="space-y-3">
              {/* Filter bar */}
              <div className="rf-card flex flex-col gap-3 p-3.5 sm:flex-row sm:items-center sm:justify-between">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Filter className="mr-1 h-3.5 w-3.5 text-[var(--text-tertiary)]" />
                  {SEVERITY_FILTERS.map((sf) => (
                    <button
                      key={sf.key}
                      type="button"
                      onClick={() => setSeverityFilter(sf.key)}
                      className={`rounded-lg px-2.5 py-1 text-[11px] font-medium transition-colors ${
                        severityFilter === sf.key
                          ? "bg-sky-500 text-[#06111c]"
                          : "border border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                      }`}
                    >
                      {sf.label}
                    </button>
                  ))}
                </div>

                <div className="relative w-full sm:w-56">
                  <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-tertiary)]" />
                  <input
                    type="search"
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    placeholder="Filter findings…"
                    aria-label="Filter findings"
                    className="rf-input h-8 w-full rounded-lg pl-8 pr-2.5 text-xs"
                  />
                </div>
              </div>

              {filteredFindings.length > 0 ? (
                <div className="space-y-2.5">
                  {filteredFindings.map((f, idx) => (
                    <FindingCard
                      key={f.id}
                      finding={f}
                      defaultExpanded={idx < 2}
                    />
                  ))}
                </div>
              ) : (
                <div className="rf-card p-6 text-center text-xs text-[var(--text-secondary)]">
                  No findings match the current filter.
                </div>
              )}
            </div>
          ) : (
            <TechnicalDetails result={result} />
          )}
        </div>
      )}
    </div>
  );
}
