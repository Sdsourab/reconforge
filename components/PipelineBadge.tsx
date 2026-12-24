import { Cpu, Fingerprint, Timer } from "lucide-react";
import type { CompleteScanResult } from "@/lib/types/scan";

export function PipelineBadge({ result }: { result: CompleteScanResult }) {
  const { telemetry, analysis, pipeline } = result;

  return (
    <section className="rf-card flex flex-col gap-3 p-4 text-xs sm:flex-row sm:flex-wrap sm:items-center sm:justify-between">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-[var(--text-secondary)]">
        <span className="inline-flex items-center gap-1.5">
          <Cpu className="h-3.5 w-3.5 text-sky-400" />
          <span className="font-mono-tech text-[11px]">{pipeline.serverWasmEngine}</span>
        </span>
        <span className="inline-flex items-center gap-1.5">
          <Cpu className="h-3.5 w-3.5 text-emerald-400" />
          <span className="font-mono-tech text-[11px]">
            Python {pipeline.pythonVersion} ({analysis.analysisDurationMs} ms)
          </span>
        </span>
        <span className="inline-flex items-center gap-1.5">
          <Timer className="h-3.5 w-3.5 text-amber-400" />
          <span className="font-mono-tech tabular-nums text-[11px]">
            Probe {telemetry.probeDurationMs} ms · Total {pipeline.totalClientMs} ms
          </span>
        </span>
      </div>

      <div className="flex items-center gap-1.5 min-w-0 text-[var(--text-tertiary)]">
        <Fingerprint className="h-3.5 w-3.5 shrink-0 text-sky-400" />
        <span className="font-mono-tech truncate text-[11px]" title={pipeline.reportDigestSha256}>
          SHA-256: {pipeline.reportDigestSha256.slice(0, 16)}…
        </span>
      </div>
    </section>
  );
}
