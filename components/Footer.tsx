import { ShieldAlert } from "lucide-react";

export function Footer() {
  return (
    <footer className="no-print mt-12 border-t border-[var(--border-subtle)] bg-[#070a0f]">
      <div className="mx-auto flex max-w-6xl flex-col gap-3 px-4 py-6 text-xs text-[var(--text-secondary)] sm:flex-row sm:items-center sm:justify-between sm:px-6">
        <div className="flex items-start gap-2 sm:items-center">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-400 sm:mt-0" />
          <p className="leading-relaxed">
            <strong className="text-[var(--text-primary)]">Ethical Use Only:</strong>{" "}
            Only scan websites you own or have explicit permission to test. Automated checks are not a penetration test.
          </p>
        </div>
        <p className="font-mono-tech shrink-0 text-[11px] text-[var(--text-tertiary)]">
          Rust/WASM · Python 3.12 · Next.js
        </p>
      </div>
    </footer>
  );
}
