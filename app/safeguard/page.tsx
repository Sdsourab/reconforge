"use client";

import React, { useState } from "react";
import {
  AlertTriangle,
  BatteryCharging,
  Download,
  ExternalLink,
  HardDrive,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
} from "lucide-react";
import type { SafeguardResult } from "@/lib/security/safeguard";

export default function SafeguardPage() {
  const [urlInput, setUrlInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [data, setData] = useState<SafeguardResult | null>(null);

  const handleCheck = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!urlInput.trim() || loading) return;
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/safeguard", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: urlInput.trim() }),
      });
      const payload = (await res.json().catch(() => ({}))) as SafeguardResult & { error?: string };
      if (!res.ok || !("verdict" in payload)) {
        setError(payload.error ?? `Request failed (HTTP ${res.status}).`);
        return;
      }
      setData(payload);
    } catch {
      setError("Network error while checking the link.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Hero + Direct Android APK Download */}
      <section className="rf-card flex flex-col gap-5 p-5 sm:flex-row sm:items-center sm:justify-between sm:p-6">
        <div className="min-w-0 space-y-2">
          <div className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-[11px] font-medium text-emerald-300">
            <Smartphone className="h-3.5 w-3.5" />
            <span>Android Safeguard App v1.0.0</span>
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-[var(--text-primary)] sm:text-3xl">
            Link &amp; Facebook Phishing Safeguard
          </h1>
          <p className="max-w-2xl text-xs leading-relaxed text-[var(--text-secondary)] sm:text-sm">
            Checks suspicious Facebook (<code className="font-mono-tech text-sky-300">l.facebook.com</code>), Messenger, and WhatsApp links for brand impersonation, typosquatting, brand-new scam domains, untrusted TLS, and password lures before you open them.
          </p>
          <div className="flex flex-wrap gap-3 pt-1 text-[11px] text-[var(--text-secondary)]">
            <span className="inline-flex items-center gap-1.5">
              <BatteryCharging className="h-3.5 w-3.5 text-emerald-400" />
              Zero background battery drain
            </span>
            <span className="inline-flex items-center gap-1.5">
              <HardDrive className="h-3.5 w-3.5 text-sky-400" />
              56 KB APK · ≤32 KB cache
            </span>
          </div>
        </div>

        <div className="flex shrink-0 flex-col gap-2">
          <a
            href="/downloads/reconforge-safeguard.apk"
            download="ReconForge-Safeguard-v1.0.0.apk"
            className="inline-flex items-center justify-center gap-2 rounded-xl bg-emerald-500 px-5 py-3 text-sm font-semibold text-[#04140b] transition-colors hover:bg-emerald-400"
          >
            <Download className="h-4 w-4" />
            <span>Download Android APK</span>
          </a>
          <p className="text-center text-[11px] text-[var(--text-tertiary)]">
            56 KB · Signed V2 · Android 8.0+
          </p>
        </div>
      </section>

      {/* Live Web Link Checker */}
      <section className="rf-card p-5 sm:p-6">
        <h2 className="text-sm font-semibold text-[var(--text-primary)]">
          Test Any Link Now
        </h2>
        <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
          Paste a Facebook redirect link, shortened link, or suspicious URL to test the live Safeguard engine.
        </p>

        <form onSubmit={handleCheck} className="mt-4 flex flex-col gap-2.5 sm:flex-row">
          <input
            type="text"
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
            placeholder="https://l.facebook.com/l.php?u=https%3A%2F%2F..."
            aria-label="Link to check"
            className="rf-input font-mono-tech h-11 min-w-0 flex-1 rounded-xl px-3.5 text-xs sm:text-sm"
          />
          <button
            type="submit"
            disabled={loading || !urlInput.trim()}
            className="inline-flex h-11 shrink-0 items-center justify-center gap-2 rounded-xl bg-sky-500 px-5 text-xs font-semibold text-[#06111c] hover:bg-sky-400 disabled:opacity-50 sm:text-sm"
          >
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : null}
            <span>{loading ? "Checking…" : "Check Link"}</span>
          </button>
        </form>

        {error && (
          <p className="mt-3 rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-200">
            {error}
          </p>
        )}

        {data && (
          <div className="mt-5 space-y-4">
            <div
              className={`rounded-xl border p-4 sm:p-5 ${
                data.verdict === "danger"
                  ? "border-red-500/40 bg-red-500/10"
                  : data.verdict === "caution"
                    ? "border-amber-500/40 bg-amber-500/10"
                    : "border-emerald-500/35 bg-emerald-500/10"
              }`}
            >
              <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <div className="flex items-start gap-3">
                  {data.verdict === "danger" ? (
                    <ShieldAlert className="mt-0.5 h-6 w-6 shrink-0 text-red-400" />
                  ) : data.verdict === "caution" ? (
                    <AlertTriangle className="mt-0.5 h-6 w-6 shrink-0 text-amber-400" />
                  ) : (
                    <ShieldCheck className="mt-0.5 h-6 w-6 shrink-0 text-emerald-400" />
                  )}
                  <div className="min-w-0">
                    <h3 className="text-base font-semibold uppercase tracking-wide text-[var(--text-primary)]">
                      {data.verdict === "danger"
                        ? "High Risk — Do Not Enter Credentials"
                        : data.verdict === "caution"
                          ? "Caution — Verify Carefully"
                          : "Looks Safe"}
                    </h3>
                    <p className="mt-1 text-xs leading-relaxed text-[var(--text-secondary)]">
                      {data.summary}
                    </p>
                  </div>
                </div>
                <div className="rf-card-sub shrink-0 px-4 py-2 text-center">
                  <p className="text-[10px] uppercase tracking-wider text-[var(--text-tertiary)]">
                    Risk Score
                  </p>
                  <p className="font-mono-tech tabular-nums text-xl font-semibold text-[var(--text-primary)]">
                    {data.riskScore}/100
                  </p>
                </div>
              </div>

              <div className="mt-4 grid gap-2 text-xs sm:grid-cols-2">
                <div className="rf-card-sub p-2.5">
                  <span className="text-[var(--text-tertiary)]">Final Destination</span>
                  <p className="font-mono-tech mt-0.5 break-all text-[var(--text-primary)]">
                    {data.finalUrl}
                  </p>
                </div>
                <div className="rf-card-sub p-2.5">
                  <span className="text-[var(--text-tertiary)]">Domain Age / Hops</span>
                  <p className="font-mono-tech mt-0.5 text-[var(--text-primary)]">
                    {data.domainAgeDays !== null ? `${data.domainAgeDays} days old` : "Unknown age"} · {data.redirectHops} redirect hop(s)
                  </p>
                </div>
              </div>
            </div>

            <div className="space-y-2">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--text-tertiary)]">
                Analysis Signals ({data.reasons.length})
              </h3>
              {data.reasons.map((r, i) => (
                <div key={`${r.code}-${i}`} className="rf-card-sub flex items-start gap-2.5 p-3 text-xs">
                  <span
                    className={`mt-0.5 shrink-0 rounded px-1.5 py-0.5 font-mono-tech text-[10px] font-semibold uppercase ${
                      r.severity === "high"
                        ? "bg-red-500/20 text-red-300"
                        : r.severity === "medium"
                          ? "bg-amber-500/20 text-amber-300"
                          : r.severity === "good"
                            ? "bg-emerald-500/20 text-emerald-300"
                            : "bg-sky-500/20 text-sky-300"
                    }`}
                  >
                    {r.severity}
                  </span>
                  <div className="min-w-0">
                    <p className="font-semibold text-[var(--text-primary)]">{r.title}</p>
                    <p className="mt-0.5 text-[var(--text-secondary)]">{r.detail}</p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </section>

      {/* Facebook Setup Guide */}
      <section className="rf-card p-5 sm:p-6">
        <div className="flex items-center gap-2">
          <ExternalLink className="h-4 w-4 text-sky-400" />
          <h2 className="text-sm font-semibold text-[var(--text-primary)]">
            How to Protect Facebook Links Automatically on Android
          </h2>
        </div>
        <ol className="mt-3 list-decimal space-y-2 pl-5 text-xs leading-relaxed text-[var(--text-secondary)]">
          <li>Install <strong className="text-[var(--text-primary)]">ReconForge Safeguard APK</strong> on your Android phone.</li>
          <li>Open the app and tap <strong className="text-[var(--text-primary)]">Set as Default Link Guard</strong> (in Android Default Apps → Browser app).</li>
          <li>Inside <strong className="text-[var(--text-primary)]">Facebook App</strong>: tap Menu → Settings → Media → turn ON <strong className="text-[var(--text-primary)]">&ldquo;Links open externally&rdquo;</strong>.</li>
          <li>From now on, tapping any link in Facebook, Messenger, WhatsApp, or SMS wakes Safeguard briefly, warns loudly if risky, and opens safe sites directly in your browser with zero background battery usage.</li>
        </ol>
      </section>
    </div>
  );
}
