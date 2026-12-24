"use client";

import React, { useEffect, useState } from "react";
import { AlertTriangle, Loader2, RotateCcw, Search, ShieldCheck } from "lucide-react";
import { useScan } from "@/components/ScanContext";

interface ScannerProps {
  compact?: boolean;
}

export function Scanner({ compact = false }: ScannerProps) {
  const { stage, error, lastTarget, runScan } = useScan();
  const [input, setInput] = useState(lastTarget);
  const [authorized, setAuthorized] = useState(true);

  useEffect(() => {
    if (lastTarget && !input) {
      setInput(lastTarget);
    }
  }, [lastTarget, input]);

  const busy =
    stage === "normalizing" ||
    stage === "probing" ||
    stage === "analyzing" ||
    stage === "hashing";

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (busy) return;
    await runScan(input, authorized);
  };

  return (
    <div className={compact ? "rf-card p-4 sm:p-5" : "rf-card p-5 sm:p-8"}>
      {!compact && (
        <div className="mb-6 text-center">
          <h1 className="text-3xl font-semibold tracking-tight text-[var(--text-primary)] sm:text-4xl">
            ReconForge
          </h1>
          <p className="mt-2 text-sm text-[var(--text-secondary)] sm:text-base">
            Understand your attack surface before attackers do.
          </p>
        </div>
      )}

      <form onSubmit={handleSubmit} className="mx-auto max-w-2xl space-y-3" noValidate>
        <div className="flex flex-col gap-2.5 sm:flex-row">
          <label htmlFor="reconforge-target-input" className="sr-only">
            Target domain or URL
          </label>
          <div className="relative min-w-0 flex-1">
            <Search
              className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--text-tertiary)]"
              aria-hidden="true"
            />
            <input
              id="reconforge-target-input"
              type="text"
              inputMode="url"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="https://example.com or domain.com"
              disabled={busy}
              className="rf-input font-mono-tech h-12 w-full rounded-xl pl-10 pr-4 text-sm sm:text-[15px]"
            />
          </div>

          <button
            id="reconforge-scan-button"
            type="submit"
            disabled={busy || input.trim().length === 0}
            className="inline-flex h-12 shrink-0 items-center justify-center gap-2 rounded-xl bg-sky-500 px-6 text-sm font-semibold text-[#06111c] transition-colors hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {busy ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" />
                <span>Scanning…</span>
              </>
            ) : (
              <span>SCAN</span>
            )}
          </button>
        </div>

        <div className="flex flex-col gap-2 pt-1 text-xs text-[var(--text-secondary)] sm:flex-row sm:items-center sm:justify-between">
          <label
            htmlFor="reconforge-auth-check"
            className="flex cursor-pointer items-start gap-2 select-none"
          >
            <input
              id="reconforge-auth-check"
              type="checkbox"
              checked={authorized}
              onChange={(e) => setAuthorized(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-[var(--border-strong)] bg-[#090e15] accent-sky-500"
            />
            <span>I own this domain or have explicit permission to test it.</span>
          </label>
          <span className="inline-flex items-center gap-1.5 text-[11px] text-emerald-400/90">
            <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
            <span>Passive &amp; non-destructive</span>
          </span>
        </div>

        {!compact && (
          <p className="pt-1 text-center text-[11px] text-[var(--text-tertiary)]">
            Only scan websites you own or have explicit permission to test.
          </p>
        )}
      </form>

      {stage === "error" && error && (
        <div
          role="alert"
          className="mx-auto mt-4 flex max-w-2xl flex-col gap-3 rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-200 sm:flex-row sm:items-center sm:justify-between"
        >
          <div className="flex items-start gap-2.5 min-w-0">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
            <p className="break-words leading-snug">{error}</p>
          </div>
          <button
            type="button"
            onClick={() => void runScan(input, authorized)}
            className="inline-flex shrink-0 items-center justify-center gap-1.5 rounded-lg border border-red-400/30 bg-red-500/15 px-3 py-1.5 text-xs font-medium text-red-100 hover:bg-red-500/25"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>Retry</span>
          </button>
        </div>
      )}
    </div>
  );
}
