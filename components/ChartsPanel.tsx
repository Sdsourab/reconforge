import type { CategoryRollup, SeverityCounts } from "@/lib/types/scan";

export function ChartsPanel({
  severityCounts,
  categories,
  headerStats,
}: {
  severityCounts: SeverityCounts;
  categories: CategoryRollup[];
  headerStats: { good: number; warning: number; missing: number; total: number };
}) {
  const severityRows = [
    { key: "critical", label: "Critical", count: severityCounts.critical, color: "#ef4444" },
    { key: "high", label: "High", count: severityCounts.high, color: "#f97316" },
    { key: "medium", label: "Medium", count: severityCounts.medium, color: "#f59e0b" },
    { key: "low", label: "Low", count: severityCounts.low, color: "#38bdf8" },
    { key: "info", label: "Info", count: severityCounts.info, color: "#64748b" },
    { key: "pass", label: "Pass", count: severityCounts.pass, color: "#22c55e" },
  ];
  const maxCount = Math.max(1, ...severityRows.map((r) => r.count));

  const passedTotal = severityCounts.pass;
  const issueTotal =
    severityCounts.critical +
    severityCounts.high +
    severityCounts.medium +
    severityCounts.low;
  const infoTotal = severityCounts.info;
  const grandTotal = Math.max(1, passedTotal + issueTotal + infoTotal);

  const r = 42;
  const c = 2 * Math.PI * r;
  const passArc = (passedTotal / grandTotal) * c;
  const issueArc = (issueTotal / grandTotal) * c;
  const infoArc = (infoTotal / grandTotal) * c;

  return (
    <div className="grid gap-4 lg:grid-cols-3">
      {/* Chart 1: Findings by severity */}
      <section className="rf-card p-5">
        <h2 className="text-sm font-semibold text-[var(--text-primary)]">
          Findings by Severity
        </h2>
        <p className="mt-0.5 text-xs text-[var(--text-tertiary)]">
          Distribution across all evaluated checks
        </p>

        <div className="mt-4 space-y-2.5">
          {severityRows.map((row) => (
            <div key={row.key} className="space-y-1">
              <div className="flex items-center justify-between text-xs">
                <span className="text-[var(--text-secondary)]">{row.label}</span>
                <span className="font-mono-tech tabular-nums font-medium text-[var(--text-primary)]">
                  {row.count}
                </span>
              </div>
              <div className="h-2 overflow-hidden rounded-full bg-[#151e2c]">
                <div
                  className="h-full rounded-full transition-all"
                  style={{
                    width: `${row.count === 0 ? 0 : Math.max(4, (row.count / maxCount) * 100)}%`,
                    backgroundColor: row.color,
                  }}
                />
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Chart 2: Passed vs Warning/Issue Donut */}
      <section className="rf-card p-5">
        <h2 className="text-sm font-semibold text-[var(--text-primary)]">
          Passed vs. Actionable Checks
        </h2>
        <p className="mt-0.5 text-xs text-[var(--text-tertiary)]">
          Ratio of clean controls to review items
        </p>

        <div className="mt-4 flex flex-col items-center gap-4 sm:flex-row lg:flex-col xl:flex-row">
          <div className="relative h-28 w-28 shrink-0">
            <svg viewBox="0 0 112 112" className="h-full w-full -rotate-90" role="img" aria-label="Passed versus warning checks chart">
              <circle cx="56" cy="56" r={r} fill="none" stroke="#151e2c" strokeWidth="14" />
              <circle
                cx="56"
                cy="56"
                r={r}
                fill="none"
                stroke="#22c55e"
                strokeWidth="14"
                strokeDasharray={`${passArc} ${c}`}
                strokeDashoffset={0}
              />
              <circle
                cx="56"
                cy="56"
                r={r}
                fill="none"
                stroke="#f59e0b"
                strokeWidth="14"
                strokeDasharray={`${issueArc} ${c}`}
                strokeDashoffset={-passArc}
              />
              <circle
                cx="56"
                cy="56"
                r={r}
                fill="none"
                stroke="#38bdf8"
                strokeWidth="14"
                strokeDasharray={`${infoArc} ${c}`}
                strokeDashoffset={-(passArc + issueArc)}
              />
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center">
              <span className="font-mono-tech tabular-nums text-lg font-semibold text-[var(--text-primary)]">
                {Math.round((passedTotal / grandTotal) * 100)}%
              </span>
              <span className="text-[10px] text-[var(--text-tertiary)]">passed</span>
            </div>
          </div>

          <ul className="w-full space-y-2 text-xs">
            <li className="flex items-center justify-between gap-2">
              <span className="flex items-center gap-2 text-[var(--text-secondary)]">
                <span className="h-2.5 w-2.5 rounded-sm bg-emerald-500" />
                Passed
              </span>
              <span className="font-mono-tech tabular-nums font-medium">{passedTotal}</span>
            </li>
            <li className="flex items-center justify-between gap-2">
              <span className="flex items-center gap-2 text-[var(--text-secondary)]">
                <span className="h-2.5 w-2.5 rounded-sm bg-amber-500" />
                Review / Issues
              </span>
              <span className="font-mono-tech tabular-nums font-medium">{issueTotal}</span>
            </li>
            <li className="flex items-center justify-between gap-2">
              <span className="flex items-center gap-2 text-[var(--text-secondary)]">
                <span className="h-2.5 w-2.5 rounded-sm bg-sky-400" />
                Informational
              </span>
              <span className="font-mono-tech tabular-nums font-medium">{infoTotal}</span>
            </li>
            <li className="mt-2 border-t border-[var(--border-subtle)] pt-2 text-[11px] text-[var(--text-tertiary)]">
              Headers: {headerStats.good} good · {headerStats.warning} partial · {headerStats.missing} missing
            </li>
          </ul>
        </div>
      </section>

      {/* Chart 3: Security Categories Health */}
      <section className="rf-card p-5">
        <h2 className="text-sm font-semibold text-[var(--text-primary)]">
          Checks by Category
        </h2>
        <p className="mt-0.5 text-xs text-[var(--text-tertiary)]">
          Pass vs. issue density per domain area
        </p>

        <div className="mt-4 space-y-2.5">
          {categories.slice(0, 7).map((cat) => {
            const total = Math.max(1, cat.totalChecks);
            const passPct = (cat.passedChecks / total) * 100;
            const issuePct = (cat.issueChecks / total) * 100;
            return (
              <div key={cat.category} className="space-y-1">
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="truncate text-[var(--text-secondary)]">{cat.category}</span>
                  <span className="font-mono-tech tabular-nums shrink-0 text-[11px] text-[var(--text-tertiary)]">
                    {cat.passedChecks}/{cat.totalChecks}
                  </span>
                </div>
                <div className="flex h-2 overflow-hidden rounded-full bg-[#151e2c]">
                  <div className="h-full bg-emerald-500" style={{ width: `${passPct}%` }} />
                  <div className="h-full bg-amber-500" style={{ width: `${issuePct}%` }} />
                </div>
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
}
