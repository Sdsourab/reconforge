"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { Shield, FileText, SearchCheck, LayoutDashboard, ShieldAlert } from "lucide-react";

const NAV_ITEMS = [
  { href: "/", label: "Scan", icon: LayoutDashboard },
  { href: "/safeguard", label: "Guard", icon: ShieldAlert },
  { href: "/scan", label: "Findings", icon: SearchCheck },
  { href: "/report", label: "Report", icon: FileText },
];

export function Header() {
  const pathname = usePathname();

  return (
    <header className="no-print sticky top-0 z-40 border-b border-[var(--border-subtle)] bg-[#080c12]/90 backdrop-blur-md">
      <div className="mx-auto flex max-w-6xl items-center justify-between gap-2 px-3 py-2.5 sm:gap-3 sm:px-6 sm:py-3">
        <Link
          href="/"
          className="flex min-w-0 shrink-0 items-center gap-1.5 text-[var(--text-primary)] hover:opacity-90 sm:gap-2.5"
        >
          <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-sky-400/30 bg-sky-500/10 text-sky-400 sm:h-8 sm:w-8">
            <Shield className="h-3.5 w-3.5 sm:h-4 sm:w-4" strokeWidth={2.2} />
          </span>
          <span className="text-sm font-semibold tracking-tight sm:text-base">ReconForge</span>
        </Link>

        <nav aria-label="Primary navigation" className="flex shrink-0 items-center gap-1 sm:gap-1.5">
          {NAV_ITEMS.map(({ href, label, icon: Icon }) => {
            const active = pathname === href;
            return (
              <Link
                key={href}
                href={href}
                className={`flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg px-2 py-1.5 text-xs font-medium transition-colors sm:px-3 sm:text-sm ${
                  active
                    ? "bg-[#162131] text-[var(--text-primary)] border border-[var(--border-strong)]"
                    : "text-[var(--text-secondary)] border border-transparent hover:bg-[#101823] hover:text-[var(--text-primary)]"
                }`}
              >
                <Icon className="hidden h-3.5 w-3.5 shrink-0 sm:block" />
                <span>{label}</span>
              </Link>
            );
          })}
        </nav>
      </div>
    </header>
  );
}
