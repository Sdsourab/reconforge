import type { CompleteScanResult } from "@/lib/types/scan";

export function buildMarkdownReport(result: CompleteScanResult): string {
  const { telemetry, analysis, pipeline } = result;
  const lines: string[] = [];

  lines.push(`# ReconForge Security Assessment Report`);
  lines.push("");
  lines.push(`- **Target:** \`${telemetry.target}\``);
  lines.push(`- **Final Destination:** \`${telemetry.finalUrl}\``);
  lines.push(`- **Scan Timestamp:** ${telemetry.scannedAt}`);
  lines.push(`- **Overall Security Score:** **${analysis.score.score}/100** (${analysis.score.band})`);
  lines.push(`- **Report Digest (Rust/WASM SHA-256):** \`${pipeline.reportDigestSha256}\``);
  lines.push("");
  lines.push(`## Executive Summary`);
  lines.push("");
  lines.push(analysis.executiveSummary);
  lines.push("");
  lines.push(`## Score Breakdown`);
  lines.push("");
  for (const factor of analysis.score.factors) {
    const prefix = factor.direction === "positive" ? "+" : `${factor.delta}`;
    lines.push(`- \`${prefix}\` ${factor.label}`);
  }
  lines.push("");
  lines.push(`## Findings (${analysis.findings.length})`);
  lines.push("");

  for (const f of analysis.findings) {
    lines.push(`### [${f.severity.toUpperCase()}] ${f.title}`);
    lines.push(`- **Category:** ${f.category}`);
    lines.push(`- **Status:** ${f.status}`);
    lines.push(`- **Confidence:** ${f.confidence}`);
    lines.push(`- **Why It Matters:** ${f.whyItMatters}`);
    lines.push(`- **Evidence:** \`${f.evidence}\``);
    lines.push(`- **Recommendation:** ${f.recommendation}`);
    lines.push("");
  }

  if (telemetry.wasmAnalysis.technologies.length > 0) {
    lines.push(`## Observable Technology Hints (Probabilistic)`);
    lines.push("");
    for (const t of telemetry.wasmAnalysis.technologies) {
      lines.push(`- **${t.name}** (${t.category}) — ${t.confidence} confidence — ${t.evidence}`);
    }
    lines.push("");
  }

  lines.push(`## Limitations`);
  lines.push("");
  for (const lim of analysis.limitations) {
    lines.push(`- ${lim}`);
  }
  lines.push("");
  lines.push(`## Ethical-Use Disclaimer`);
  lines.push("");
  lines.push(`> ${analysis.disclaimer}`);
  lines.push("");

  return lines.join("\n");
}

export function triggerFileDownload(
  content: string,
  filename: string,
  mimeType: string
): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}
