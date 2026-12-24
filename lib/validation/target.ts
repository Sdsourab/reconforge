import { z } from "zod";
import type { NormalizedTargetResult } from "@/lib/types/scan";

export const scanRequestSchema = z.object({
  target: z
    .string()
    .trim()
    .min(1, "Please enter a domain name or URL.")
    .max(2048, "Target URL exceeds maximum length (2048 characters)."),
  authorized: z.literal(true, {
    errorMap: () => ({
      message: "Please confirm you own this target or have explicit permission to scan it.",
    }),
  }),
});

const BLOCKED_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".home.arpa",
  ".lan",
  ".localdomain",
  ".invalid",
  ".test",
];

const BLOCKED_HOSTS = new Set([
  "localhost",
  "metadata",
  "metadata.google.internal",
  "metadata.goog",
]);

function isIpv4Literal(host: string): boolean {
  const parts = host.split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255);
}

export function isBlockedHostname(hostname: string): boolean {
  const h = hostname.trim().toLowerCase().replace(/\.$/, "");
  if (!h) return true;
  if (BLOCKED_HOSTS.has(h)) return true;
  return BLOCKED_SUFFIXES.some((s) => h.endsWith(s));
}

export function validateAndNormalizeTarget(raw: string): NormalizedTargetResult {
  const empty = (error: string): NormalizedTargetResult => ({
    valid: false,
    rawInput: raw,
    normalizedUrl: "",
    scheme: "",
    hostname: "",
    domain: "",
    port: null,
    path: "/",
    isIpLiteral: false,
    error,
  });

  const trimmed = raw.trim();
  if (!trimmed) return empty("Please enter a domain name or URL.");
  if (trimmed.length > 2048) return empty("Target URL exceeds the 2048-character limit.");
  if (/[\s\x00-\x1f\x7f]/.test(trimmed)) {
    return empty("Target must not contain whitespace or control characters.");
  }

  let candidate = trimmed;
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(candidate)) {
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(candidate) && !/^[^/:]+:\d+(\/|$)/.test(candidate)) {
      return empty("Unsupported URI scheme. Enter a domain or http(s) URL.");
    }
    candidate = `https://${candidate.replace(/^\/\//, "")}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return empty("Invalid URL format. Enter a domain like example.com.");
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return empty("Only http:// and https:// targets are permitted.");
  }
  if (parsed.username || parsed.password) {
    return empty("Embedded credentials (user:pass@host) are not allowed.");
  }

  if (parsed.port && parsed.port !== "80" && parsed.port !== "443") {
    return empty("Only standard web ports (80 and 443) are permitted.");
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, "");
  if (!hostname || hostname.length > 253) {
    return empty("Invalid hostname length.");
  }

  if (hostname.includes(":") || hostname.startsWith("[") || isIpv4Literal(hostname)) {
    return empty("Direct IP scanning is disabled. Enter a public domain name.");
  }

  if (isBlockedHostname(hostname)) {
    return empty("Local, internal, and reserved hostnames are blocked for safety.");
  }

  const labels = hostname.split(".");
  if (labels.length < 2) {
    return empty("Enter a fully qualified domain name (e.g., example.com).");
  }
  for (const label of labels) {
    if (
      label.length === 0 ||
      label.length > 63 ||
      label.startsWith("-") ||
      label.endsWith("-") ||
      !/^[a-z0-9-]+$/.test(label)
    ) {
      return empty("Domain contains invalid characters or label format.");
    }
  }
  const tld = labels[labels.length - 1];
  if (tld.length < 2 || /^\d+$/.test(tld)) {
    return empty("Invalid top-level domain.");
  }

  const scheme = parsed.protocol.slice(0, -1);
  const port = parsed.port ? Number(parsed.port) : null;
  const path = `${parsed.pathname || "/"}${parsed.search || ""}`;
  const defaultPort = scheme === "https" ? 443 : 80;
  const portPart = port && port !== defaultPort ? `:${port}` : "";
  const normalizedUrl = `${scheme}://${hostname}${portPart}${path}`;

  const domain = extractRegistrableDomain(hostname);

  return {
    valid: true,
    rawInput: raw,
    normalizedUrl,
    scheme,
    hostname,
    domain,
    port,
    path,
    isIpLiteral: false,
    error: null,
  };
}

function extractRegistrableDomain(hostname: string): string {
  const labels = hostname.split(".");
  if (labels.length <= 2) return hostname;
  const tail = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
  const multi = new Set([
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.jp", "co.nz", "com.br", "com.bd", "edu.bd", "gov.bd", "ac.bd",
    "co.in", "com.sg",
  ]);
  return multi.has(tail) && labels.length >= 3
    ? `${labels[labels.length - 3]}.${tail}`
    : tail;
}
