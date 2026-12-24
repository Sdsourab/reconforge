"use client";

import Link from "next/link";
import { FileText } from "lucide-react";
import { useScan } from "@/components/ScanContext";
import { ReportView } from "@/components/ReportView";

export default function ReportPage() {
  const { result } = useScan();

  if (!result) {
    return (
      <div className="space-y-5">
        <div>
          <h1 className="text-xl font-semibold text-[var(--text-primary)]">
            Security Assessment Report
          </h1>
          <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
            Generate, print, or download a structured defensive reconnaissance report.
          </p>
        </div>

        <section className="rf-card flex flex-col items-center justify-center px-6 py-12 text-center">
          <FileText className="h-8 w-8 text-sky-400" />
          <h2 className="mt-3 text-base font-semibold text-[var(--text-primary)]">
            No Report Available Yet
          </h2>
          <p className="mt-1 max-w-md text-xs leading-relaxed text-[var(--text-secondary)]">
            Run a reconnaissance scan on the Overview page first to generate a complete assessment report with SHA-256 integrity hashing.
          </p>
          <Link
            href="/"
            className="mt-4 rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-[#06111c] hover:bg-sky-400"
          >
            Go to Scanner
          </Link>
        </section>
      </div>
    );
  }

  return <ReportView result={result} />;
}
