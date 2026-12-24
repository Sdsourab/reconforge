import { CheckCircle2, AlertTriangle, XCircle, Info } from "lucide-react";
import type { CategoryRollup } from "@/lib/types/scan";

export function CategoryStatusGrid({ categories }: { categories: CategoryRollup[] }) {
  return (
    <section className="rf-card p-5">
      <div className="mb-3 flex items-center justify-between gap-2">
        <h2 className="text-sm font-semibold text-[var(--text-primary)]">
          Security Category Overview
        </h2>
        <span className="text-xs text-[var(--text-tertiary)]">
          {categories.length} areas checked
        </span>
      </div>

      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-5">
        {categories.map((cat) => {
          const isGood = cat.status === "good" || cat.status === "strong";
          const isWarn = cat.status === "warning";
          const isCrit = cat.status === "critical";

          const badgeClass = isCrit
            ? "border-red-500/30 bg-red-500/10 text-red-300"
            : isWarn
              ? "border-amber-500/30 bg-amber-500/10 text-amber-300"
              : isGood
                ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-300"
                : "border-sky-500/25 bg-sky-500/10 text-sky-300";

          const Icon = isCrit
            ? XCircle
            : isWarn
              ? AlertTriangle
              : isGood
                ? CheckCircle2
                : Info;

          const label = isCrit
            ? "Critical"
            : isWarn
              ? "Warning"
              : isGood
                ? "Good"
                : "Info";

          return (
            <div
              key={cat.category}
              className="flex min-w-0 flex-col justify-between rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-3"
            >
              <div className="flex items-center justify-between gap-1.5">
                <Icon
                  className={`h-4 w-4 shrink-0 ${
                    isCrit
                      ? "text-red-400"
                      : isWarn
                        ? "text-amber-400"
                        : isGood
                          ? "text-emerald-400"
                          : "text-sky-400"
                  }`}
                />
                <span
                  className={`rounded-full border px-2 py-0.5 text-[10px] font-medium ${badgeClass}`}
                >
                  {label}
                </span>
              </div>
              <p className="mt-2.5 truncate text-xs font-medium text-[var(--text-primary)]">
                {cat.category}
              </p>
              <p className="mt-0.5 text-[11px] text-[var(--text-tertiary)]">
                {cat.passedChecks}/{cat.totalChecks} passed
              </p>
            </div>
          );
        })}
      </div>
    </section>
  );
}
