"use client";

import { CheckCircle2, Circle, Loader2 } from "lucide-react";
import { useScan, type ScanStage } from "@/components/ScanContext";

const STEPS: Array<{ key: ScanStage; label: string; runtime: string }> = [
  { key: "normalizing", label: "Target validation & URL normalization", runtime: "Rust/WASM" },
  { key: "probing", label: "SSRF-guarded probe, TLS & DNS lookup", runtime: "Node + WASM" },
  { key: "analyzing", label: "Security rules, risk score & patterns", runtime: "Python 3.12" },
  { key: "hashing", label: "SHA-256 report integrity digest", runtime: "Rust/WASM" },
];

const ORDER: ScanStage[] = ["normalizing", "probing", "analyzing", "hashing", "complete"];

export function ScanProgress() {
  const { stage, stageNote } = useScan();
  if (stage === "idle" || stage === "error" || stage === "complete") {
    return null;
  }

  const activeIndex = ORDER.indexOf(stage);

  return (
    <section
      aria-live="polite"
      className="rf-card mt-5 p-5"
    >
      <div className="mb-4 flex items-center justify-between gap-2">
        <h2 className="text-sm font-semibold text-[var(--text-primary)]">
          Live Reconnaissance Pipeline
        </h2>
        <span className="font-mono-tech text-[11px] text-sky-400">
          Step {Math.min(activeIndex + 1, 4)} / 4
        </span>
      </div>

      <ol className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {STEPS.map((step, idx) => {
          const done = activeIndex > idx;
          const current = activeIndex === idx;
          return (
            <li
              key={step.key}
              className={`rounded-xl border p-3 transition-colors ${
                current
                  ? "border-sky-500/40 bg-sky-500/10"
                  : done
                    ? "border-emerald-500/30 bg-emerald-500/5"
                    : "border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                {done ? (
                  <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
                ) : current ? (
                  <Loader2 className="h-4 w-4 shrink-0 animate-spin text-sky-400" />
                ) : (
                  <Circle className="h-4 w-4 shrink-0 text-[var(--text-tertiary)]" />
                )}
                <span className="font-mono-tech text-[10px] uppercase tracking-wider text-[var(--text-tertiary)]">
                  {step.runtime}
                </span>
              </div>
              <p className="mt-2 text-xs font-medium leading-snug text-[var(--text-primary)]">
                {step.label}
              </p>
            </li>
          );
        })}
      </ol>

      {stageNote && (
        <p className="mt-3 text-xs text-[var(--text-secondary)]">{stageNote}</p>
      )}
    </section>
  );
}
