"use client";

import { useState } from "react";
import { ChevronDown, ChevronUp } from "lucide-react";
import type { Finding, Severity } from "@/lib/types/scan";

function severityStyle(severity: Severity): { label: string; badge: string } {
  switch (severity) {
    case "critical":
      return {
        label: "CRITICAL",
        badge: "bg-red-500/15 text-red-300 border-red-500/30",
      };
    case "high":
      return {
        label: "HIGH",
        badge: "bg-orange-500/15 text-orange-300 border-orange-500/30",
      };
    case "medium":
      return {
        label: "MEDIUM",
        badge: "bg-amber-500/15 text-amber-300 border-amber-500/30",
      };
    case "low":
      return {
        label: "LOW",
        badge: "bg-sky-500/15 text-sky-300 border-sky-500/30",
      };
    case "info":
      return {
        label: "INFO",
        badge: "bg-slate-500/15 text-slate-300 border-slate-500/30",
      };
    case "pass":
      return {
        label: "PASS",
        badge: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
      };
  }
}

export function FindingCard({
  finding,
  defaultExpanded = false,
}: {
  finding: Finding;
  defaultExpanded?: boolean;
}) {
  const [expanded, setExpanded] = useState(defaultExpanded);
  const style = severityStyle(finding.severity);

  return (
    <article className="rf-card overflow-hidden">
      <button
        type="button"
        onClick={() => setExpanded((v) => !v)}
        aria-expanded={expanded}
        className="flex w-full items-start justify-between gap-3 p-4 text-left transition-colors hover:bg-[#121a26] sm:items-center"
      >
        <div className="flex min-w-0 flex-1 flex-col gap-2 sm:flex-row sm:items-center sm:gap-3">
          <span
            className={`inline-flex w-fit shrink-0 items-center rounded-md border px-2 py-0.5 font-mono-tech text-[10px] font-semibold tracking-wider ${style.badge}`}
          >
            {style.label}
          </span>
          <div className="min-w-0">
            <h3 className="break-words text-sm font-semibold text-[var(--text-primary)]">
              {finding.title}
            </h3>
            <p className="mt-0.5 text-xs text-[var(--text-tertiary)]">
              {finding.category} · Status: {finding.status} · Confidence: {finding.confidence}
            </p>
          </div>
        </div>
        {expanded ? (
          <ChevronUp className="mt-0.5 h-4 w-4 shrink-0 text-[var(--text-tertiary)] sm:mt-0" />
        ) : (
          <ChevronDown className="mt-0.5 h-4 w-4 shrink-0 text-[var(--text-tertiary)] sm:mt-0" />
        )}
      </button>

      {expanded && (
        <div className="space-y-3 border-t border-[var(--border-subtle)] bg-[#0b1017] p-4 text-xs leading-relaxed">
          <div>
            <span className="font-semibold uppercase tracking-wider text-[var(--text-tertiary)]">
              Evidence
            </span>
            <pre className="font-mono-tech mt-1 overflow-x-auto whitespace-pre-wrap break-words rounded-lg border border-[var(--border-subtle)] bg-[#080c12] p-2.5 text-[11px] text-sky-200/90">
              {finding.evidence}
            </pre>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <span className="font-semibold uppercase tracking-wider text-[var(--text-tertiary)]">
                Why It Matters
              </span>
              <p className="mt-1 text-[var(--text-secondary)]">{finding.whyItMatters}</p>
            </div>
            <div>
              <span className="font-semibold uppercase tracking-wider text-[var(--text-tertiary)]">
                Recommendation
              </span>
              <p className="mt-1 text-[var(--text-primary)]">{finding.recommendation}</p>
            </div>
          </div>
        </div>
      )}
    </article>
  );
}
