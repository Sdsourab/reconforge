import { ArrowRight, Cookie, Cpu, Globe, Lock, ShieldAlert } from "lucide-react";
import type { CompleteScanResult } from "@/lib/types/scan";

export function TechnicalDetails({ result }: { result: CompleteScanResult }) {
  const { telemetry } = result;
  const { tls, dns, wasmAnalysis, redirectChain, httpRedirectChain } = telemetry;
  const combinedChain =
    httpRedirectChain.length > 0 && redirectChain.length > 0
      ? httpRedirectChain
      : redirectChain;

  return (
    <div className="space-y-4">
      {/* Redirect Chain */}
      <section className="rf-card p-5">
        <div className="mb-3 flex items-center gap-2">
          <ArrowRight className="h-4 w-4 text-sky-400" />
          <h2 className="text-sm font-semibold text-[var(--text-primary)]">Redirect Chain</h2>
        </div>
        <div className="flex flex-col gap-2">
          {combinedChain.map((hop, i) => (
            <div
              key={`${hop.url}-${i}`}
              className="rf-card-sub flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs"
            >
              <span className="font-mono-tech min-w-0 break-all text-[var(--text-primary)]">
                {hop.url}
              </span>
              <span className="font-mono-tech shrink-0 rounded bg-[#0a111a] px-2 py-0.5 text-[11px] text-sky-300">
                {hop.statusCode > 0 ? `HTTP ${hop.statusCode}` : "Destination"}
              </span>
            </div>
          ))}
        </div>
      </section>

      <div className="grid gap-4 lg:grid-cols-2">
        {/* TLS Details */}
        <section className="rf-card p-5">
          <div className="mb-3 flex items-center gap-2">
            <Lock className="h-4 w-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">TLS Certificate</h2>
          </div>
          {tls.available ? (
            <dl className="grid grid-cols-1 gap-2.5 text-xs sm:grid-cols-2">
              <div className="rf-card-sub p-2.5">
                <dt className="text-[var(--text-tertiary)]">Trust Status</dt>
                <dd className={`mt-0.5 font-medium ${tls.authorized ? "text-emerald-400" : "text-red-400"}`}>
                  {tls.authorized ? "Trusted" : tls.authorizationError || "Untrusted"}
                </dd>
              </div>
              <div className="rf-card-sub p-2.5">
                <dt className="text-[var(--text-tertiary)]">Protocol / Cipher</dt>
                <dd className="font-mono-tech mt-0.5 break-words text-[var(--text-primary)]">
                  {tls.protocol || "—"} {tls.cipher ? `· ${tls.cipher}` : ""}
                </dd>
              </div>
              <div className="rf-card-sub p-2.5 sm:col-span-2">
                <dt className="text-[var(--text-tertiary)]">Issuer</dt>
                <dd className="mt-0.5 break-words text-[var(--text-primary)]">{tls.issuer || "—"}</dd>
              </div>
              <div className="rf-card-sub p-2.5">
                <dt className="text-[var(--text-tertiary)]">Valid Until</dt>
                <dd className="font-mono-tech mt-0.5 text-[var(--text-primary)]">
                  {tls.validTo ? tls.validTo : "—"}
                </dd>
              </div>
              <div className="rf-card-sub p-2.5">
                <dt className="text-[var(--text-tertiary)]">Days Remaining</dt>
                <dd className="font-mono-tech tabular-nums mt-0.5 text-[var(--text-primary)]">
                  {tls.daysRemaining !== null ? `${tls.daysRemaining} days` : "—"}
                </dd>
              </div>
            </dl>
          ) : (
            <p className="text-xs text-[var(--text-secondary)]">
              {tls.error || "TLS metadata not available for this target."}
            </p>
          )}
        </section>

        {/* Technology Fingerprinting */}
        <section className="rf-card p-5">
          <div className="mb-1 flex items-center gap-2">
            <Cpu className="h-4 w-4 text-sky-400" />
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">
              Technology Fingerprinting
            </h2>
          </div>
          <p className="mb-3 text-[11px] text-[var(--text-tertiary)]">
            Probabilistic indicators from public headers &amp; markup; not guaranteed 100% accurate.
          </p>

          {wasmAnalysis.technologies.length > 0 ? (
            <ul className="space-y-2">
              {wasmAnalysis.technologies.map((tech, idx) => (
                <li
                  key={`${tech.name}-${tech.category}-${idx}`}
                  className="rf-card-sub flex items-start justify-between gap-2 p-2.5 text-xs"
                >
                  <div className="min-w-0">
                    <p className="font-medium text-[var(--text-primary)]">
                      {tech.name}{" "}
                      <span className="font-normal text-[var(--text-tertiary)]">
                        ({tech.category})
                      </span>
                    </p>
                    <p className="mt-0.5 break-words text-[11px] text-[var(--text-secondary)]">
                      {tech.evidence}
                    </p>
                  </div>
                  <span className="shrink-0 rounded-full border border-sky-500/25 bg-sky-500/10 px-2 py-0.5 text-[10px] font-medium text-sky-300">
                    {tech.confidence}
                  </span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-xs text-[var(--text-secondary)]">
              No obvious technology signatures detected in public headers or HTML markers.
            </p>
          )}
        </section>
      </div>

      {/* DNS Records */}
      <section className="rf-card p-5">
        <div className="mb-3 flex items-center gap-2">
          <Globe className="h-4 w-4 text-sky-400" />
          <h2 className="text-sm font-semibold text-[var(--text-primary)]">
            Public DNS Records
          </h2>
        </div>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {(["A", "AAAA", "CNAME", "MX", "NS", "TXT"] as const).map((type) => {
            const values = dns[type];
            return (
              <div key={type} className="rf-card-sub p-3 text-xs">
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="font-mono-tech font-semibold text-sky-400">{type}</span>
                  <span className="text-[11px] text-[var(--text-tertiary)]">{values.length}</span>
                </div>
                {values.length > 0 ? (
                  <ul className="space-y-1 font-mono-tech text-[11px] text-[var(--text-secondary)]">
                    {values.map((v, i) => (
                      <li key={i} className="break-all">
                        {v}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-[11px] text-[var(--text-tertiary)]">None observed</p>
                )}
              </div>
            );
          })}
        </div>
      </section>

      {/* Cookies & CORS */}
      <div className="grid gap-4 lg:grid-cols-2">
        <section className="rf-card p-5">
          <div className="mb-3 flex items-center gap-2">
            <Cookie className="h-4 w-4 text-amber-400" />
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">
              Observed Cookies ({wasmAnalysis.cookies.length})
            </h2>
          </div>
          {wasmAnalysis.cookies.length > 0 ? (
            <ul className="space-y-2 text-xs">
              {wasmAnalysis.cookies.map((cookie, idx) => (
                <li key={`${cookie.name}-${idx}`} className="rf-card-sub p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono-tech font-semibold text-[var(--text-primary)] break-all">
                      {cookie.name}
                    </span>
                    <div className="flex flex-wrap gap-1.5 text-[10px] font-mono-tech">
                      <span className={`rounded px-1.5 py-0.5 ${cookie.secure ? "bg-emerald-500/15 text-emerald-300" : "bg-amber-500/15 text-amber-300"}`}>
                        Secure: {cookie.secure ? "yes" : "no"}
                      </span>
                      <span className={`rounded px-1.5 py-0.5 ${cookie.httpOnly ? "bg-emerald-500/15 text-emerald-300" : "bg-amber-500/15 text-amber-300"}`}>
                        HttpOnly: {cookie.httpOnly ? "yes" : "no"}
                      </span>
                      <span className="rounded bg-[#0a111a] px-1.5 py-0.5 text-slate-300">
                        SameSite: {cookie.sameSite || "unset"}
                      </span>
                    </div>
                  </div>
                  {cookie.issues.length > 0 && (
                    <ul className="mt-2 space-y-1 text-[11px] text-amber-200/90">
                      {cookie.issues.map((issue, i) => (
                        <li key={i}>• {issue}</li>
                      ))}
                    </ul>
                  )}
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-xs text-[var(--text-secondary)]">
              No Set-Cookie headers were returned on the unauthenticated landing response.
            </p>
          )}
        </section>

        <section className="rf-card p-5">
          <div className="mb-3 flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-sky-400" />
            <h2 className="text-sm font-semibold text-[var(--text-primary)]">
              CORS Observation
            </h2>
          </div>
          <dl className="grid grid-cols-2 gap-2 text-xs">
            <div className="rf-card-sub p-2.5 col-span-2">
              <dt className="text-[var(--text-tertiary)]">Access-Control-Allow-Origin</dt>
              <dd className="font-mono-tech mt-0.5 break-all text-[var(--text-primary)]">
                {wasmAnalysis.cors.allowOrigin || "Not present"}
              </dd>
            </div>
            <div className="rf-card-sub p-2.5">
              <dt className="text-[var(--text-tertiary)]">Allow-Credentials</dt>
              <dd className="font-mono-tech mt-0.5 text-[var(--text-primary)]">
                {wasmAnalysis.cors.allowCredentials ? "true" : "false"}
              </dd>
            </div>
            <div className="rf-card-sub p-2.5">
              <dt className="text-[var(--text-tertiary)]">Allow-Methods</dt>
              <dd className="font-mono-tech mt-0.5 break-words text-[var(--text-primary)]">
                {wasmAnalysis.cors.allowMethods || "—"}
              </dd>
            </div>
          </dl>
          <ul className="mt-3 space-y-1 text-xs text-[var(--text-secondary)]">
            {wasmAnalysis.cors.notes.map((n, i) => (
              <li key={i}>• {n}</li>
            ))}
          </ul>
        </section>
      </div>
    </div>
  );
}
