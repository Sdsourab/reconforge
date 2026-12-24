import { lookup } from "node:dns/promises";
import net from "node:net";
import { isBlockedHostname } from "@/lib/validation/target";

/**
 * Checks whether an IPv4 address falls inside loopback, RFC1918, link-local,
 * CGNAT, cloud metadata, documentation, multicast, or reserved ranges.
 */
export function isBlockedIPv4(ip: string): boolean {
  const parts = ip.split(".");
  if (parts.length !== 4) return true;
  const octets = parts.map((p) => Number(p));
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;

  const [a, b, c] = octets;

  if (a === 0) return true; // 0.0.0.0/8 ("this network")
  if (a === 10) return true; // 10.0.0.0/8 (RFC1918)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local + AWS/GCP/Azure metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC1918)
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // 192.0.0.0/24 & TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 (RFC1918)
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (benchmarking)
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast + reserved + broadcast

  return false;
}

/** Expand an IPv6 address into 8 16-bit numeric hextets, supporting IPv4-embedded forms. */
function expandIPv6(rawIp: string): number[] | null {
  const ip = rawIp.split("%")[0].toLowerCase();
  if (net.isIPv6(ip) === false) return null;

  const halves = ip.split("::");
  if (halves.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const tokens = side.split(":");
    const out: number[] = [];
    for (const t of tokens) {
      if (t.includes(".")) {
        const octets = t.split(".").map((n) => Number(n));
        if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
          return null;
        }
        out.push((octets[0] << 8) | octets[1]);
        out.push((octets[2] << 8) | octets[3]);
      } else {
        const val = parseInt(t, 16);
        if (!Number.isInteger(val) || val < 0 || val > 0xffff) return null;
        out.push(val);
      }
    }
    return out;
  };

  const left = parseSide(halves[0]);
  const right = halves.length === 2 ? parseSide(halves[1]) : [];
  if (!left || !right) return null;

  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...Array<number>(missing).fill(0), ...right];
}

function hextetsToIPv4(high: number, low: number): string {
  return `${(high >> 8) & 0xff}.${high & 0xff}.${(low >> 8) & 0xff}.${low & 0xff}`;
}

export function isBlockedIPv6(ip: string): boolean {
  const h = expandIPv6(ip);
  if (!h) return true;

  // ::/128 (unspecified) and ::1/128 (loopback)
  const first7Zero = h.slice(0, 7).every((x) => x === 0);
  if (first7Zero && (h[7] === 0 || h[7] === 1)) return true;

  // IPv4-mapped ::ffff:0:0/96 or IPv4-compatible ::0:0/96
  if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && (h[5] === 0xffff || h[5] === 0)) {
    return isBlockedIPv4(hextetsToIPv4(h[6], h[7]));
  }

  // NAT64 64:ff9b::/96
  if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) {
    return isBlockedIPv4(hextetsToIPv4(h[6], h[7]));
  }

  // Unique local fc00::/7 (includes fd00:ec2::254 AWS metadata)
  if ((h[0] & 0xfe00) === 0xfc00) return true;

  // Link-local fe80::/10
  if ((h[0] & 0xffc0) === 0xfe80) return true;

  // Multicast ff00::/8
  if ((h[0] & 0xff00) === 0xff00) return true;

  // Documentation 2001:db8::/32
  if (h[0] === 0x2001 && h[1] === 0x0db8) return true;

  return false;
}

export function isBlockedIp(ip: string): boolean {
  const family = net.isIP(ip);
  if (family === 4) return isBlockedIPv4(ip);
  if (family === 6) return isBlockedIPv6(ip);
  return true;
}

export interface SafeResolution {
  hostname: string;
  address: string;
  family: 4 | 6;
  allAddresses: string[];
}

/**
 * Resolves a hostname with a timeout and rejects if ANY returned record maps
 * to a private, loopback, link-local, metadata, or otherwise blocked IP.
 * Returns a single validated IP to pin into the TCP socket (mitigating DNS rebinding).
 */
export async function resolveAndGuardHost(
  hostname: string,
  timeoutMs = 4000
): Promise<SafeResolution> {
  const normalized = hostname.trim().toLowerCase().replace(/\.$/, "");
  if (isBlockedHostname(normalized)) {
    throw new Error("Blocked hostname: local and internal domains are not permitted.");
  }
  if (net.isIP(normalized) !== 0) {
    throw new Error("Direct IP literals are not permitted. Provide a public domain name.");
  }

  const timer = new Promise<never>((_, reject) => {
    const id = setTimeout(() => reject(new Error("DNS resolution timed out.")), timeoutMs);
    id.unref?.();
  });

  const records = await Promise.race([
    lookup(normalized, { all: true, verbatim: true }),
    timer,
  ]);

  if (!records || records.length === 0) {
    throw new Error(`Could not resolve DNS records for ${normalized}.`);
  }

  const allAddresses: string[] = [];
  for (const rec of records) {
    if (isBlockedIp(rec.address)) {
      throw new Error(
        `Target resolves to a restricted or non-public address and cannot be scanned.`
      );
    }
    allAddresses.push(rec.address);
  }

  // Prefer IPv4 when available for broadest serverless outbound compatibility
  const preferred = records.find((r) => r.family === 4) ?? records[0];
  return {
    hostname: normalized,
    address: preferred.address,
    family: preferred.family === 6 ? 6 : 4,
    allAddresses,
  };
}
