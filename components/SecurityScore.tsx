import type { RiskTone, ScoreBreakdown } from "@/lib/types/scan";

function toneColor(tone: RiskTone): { stroke: string; text: string; bg: string; border: string } {
  if (tone === "strong") {
    return {
      stroke: "#22c55e",
      text: "text-emerald-400",
      bg: "bg-emerald-500/10",
      border: "border-emerald-500/30",
    };
  }
  if (tone === "good") {
    return {
      stroke: "#38bdf8",
      text: "text-sky-400",
      bg: "bg-sky-500/10",
      border: "border-sky-500/30",
    };
  }
  if (tone === "warning") {
    return {
      stroke: "#f59e0b",
      text: "text-amber-400",
      bg: "bg-amber-500/10",
      border: "border-amber-500/30",
    };
  }
  return {
    stroke: "#ef4444",
    text: "text-red-400",
    bg: "bg-red-500/10",
    border: "border-red-500/30",
  };
}

export function SecurityScore({ score }: { score: ScoreBreakdown }) {
  const palette = toneColor(score.tone);
  const radius = 58;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference - (Math.max(0, Math.min(100, score.score)) / 100) * circumference;

  const positives = score.factors.filter((f) => f.direction === "positive");
  const negatives = score.factors.filter((f) => f.direction === "negative");

  return (
    <section className="rf-card p-5 sm:p-6">
      <div className="flex flex-col gap-6 md:flex-row md:items-center">
        <div className="flex shrink-0 items-center justify-center">
          <div className="relative h-36 w-36">
            <svg
              viewBox="0 0 144 144"
              className="h-full w-full -rotate-90"
              role="img"
              aria-label={`Security score ${score.score} out of 100, rated ${score.band}`}
            >
              <circle
                cx="72"
                cy="72"
                r={radius}
                fill="none"
                stroke="#1c2738"
                strokeWidth="11"
              />
              <circle
                cx="72"
                cy="72"
                r={radius}
                fill="none"
                stroke={palette.stroke}
                strokeWidth="11"
                strokeLinecap="round"
                strokeDasharray={circumference}
                strokeDashoffset={dashOffset}
              />
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center">
              <span className="font-mono-tech tabular-nums text-3xl font-semibold text-[var(--text-primary)]">
                {score.score}
              </span>
              <span className="text-[11px] font-medium text-[var(--text-tertiary)]">/ 100</span>
            </div>
          </div>
        </div>

        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="text-base font-semibold text-[var(--text-primary)]">
              Security Posture Score
            </h2>
            <span
              className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${palette.bg} ${palette.text} ${palette.border}`}
            >
              {score.band} ({score.range})
            </span>
          </div>
          <p className="mt-1.5 text-xs leading-relaxed text-[var(--text-secondary)]">
            {score.methodology}
          </p>

          <div className="mt-4 grid gap-3 sm:grid-cols-2">
            <div>
              <h3 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-emerald-400">
                Positive Signals
              </h3>
              <ul className="space-y-1 text-xs text-[var(--text-secondary)]">
                {positives.length > 0 ? (
                  positives.slice(0, 5).map((f) => (
                    <li key={f.findingId} className="flex items-start gap-2">
                      <span className="font-mono-tech font-semibold text-emerald-400">+</span>
                      <span className="min-w-0 break-words">{f.label}</span>
                    </li>
                  ))
                ) : (
                  <li className="text-[var(--text-tertiary)]">None recorded</li>
                )}
              </ul>
            </div>
            <div>
              <h3 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-amber-400">
                Main Deductions (-{score.totalDeductions})
              </h3>
              <ul className="space-y-1 text-xs text-[var(--text-secondary)]">
                {negatives.length > 0 ? (
                  negatives.slice(0, 5).map((f) => (
                    <li key={f.findingId} className="flex items-start gap-2">
                      <span className="font-mono-tech tabular-nums font-semibold text-amber-400">
                        {f.delta}
                      </span>
                      <span className="min-w-0 break-words">{f.label}</span>
                    </li>
                  ))
                ) : (
                  <li className="text-emerald-300/80">No score deductions</li>
                )}
              </ul>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
