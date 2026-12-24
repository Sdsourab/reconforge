import { Resolver } from "node:dns/promises";
import type { DnsRecords } from "@/lib/types/scan";

function withTimeout<T>(promise: Promise<T>, ms: number, fallback: T): Promise<T> {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(fallback), ms);
    timer.unref?.();
    promise
      .then((val) => {
        clearTimeout(timer);
        resolve(val);
      })
      .catch(() => {
        clearTimeout(timer);
        resolve(fallback);
      });
  });
}

/**
 * Passive, single-host public DNS lookup (A, AAAA, CNAME, MX, NS, TXT).
 * Does not perform brute-force subdomain enumeration or zone transfers.
 */
export async function lookupPublicDns(hostname: string, domain: string): Promise<DnsRecords> {
  const resolver = new Resolver({ timeout: 2500, tries: 1 });
  const timeoutMs = 3500;

  const [aRes, aaaaRes, cnameRes, mxRes, nsRes, txtRes] = await Promise.all([
    withTimeout(resolver.resolve4(hostname), timeoutMs, [] as string[]),
    withTimeout(resolver.resolve6(hostname), timeoutMs, [] as string[]),
    withTimeout(resolver.resolveCname(hostname), timeoutMs, [] as string[]),
    withTimeout(
      resolver.resolveMx(domain).then((rows) =>
        rows
          .sort((x, y) => x.priority - y.priority)
          .map((r) => `${r.priority} ${r.exchange}`)
      ),
      timeoutMs,
      [] as string[]
    ),
    withTimeout(resolver.resolveNs(domain), timeoutMs, [] as string[]),
    withTimeout(
      resolver
        .resolveTxt(domain)
        .then((chunks) => chunks.map((parts) => parts.join("").slice(0, 220))),
      timeoutMs,
      [] as string[]
    ),
  ]);

  return {
    A: aRes.slice(0, 12),
    AAAA: aaaaRes.slice(0, 12),
    CNAME: cnameRes.slice(0, 8),
    MX: mxRes.slice(0, 10),
    NS: nsRes.slice(0, 10),
    TXT: txtRes.slice(0, 12),
  };
}
