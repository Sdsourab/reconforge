import http from "node:http";
import https from "node:https";
import type { RedirectHop } from "@/lib/types/scan";
import { resolveAndGuardHost, type SafeResolution } from "@/lib/security/ssrf";
import { validateAndNormalizeTarget } from "@/lib/validation/target";

const MAX_REDIRECTS = 5;
const MAX_BODY_BYTES = 512 * 1024; // 512 KB cap
const REQUEST_TIMEOUT_MS = 8000;
const USER_AGENT = "ReconForge-Defensive-Scanner/1.0 (+ethical-authorized-recon)";

export interface RawHttpProbeResult {
  finalUrl: string;
  isHttps: boolean;
  statusCode: number;
  headers: Record<string, string>;
  setCookies: string[];
  bodySample: string;
  bytesRead: number;
  truncated: boolean;
  redirectChain: RedirectHop[];
  responseTimeMs: number;
  resolved: SafeResolution;
}

function singlePinnedRequest(
  url: URL,
  resolved: SafeResolution,
  timeoutMs: number
): Promise<{
  statusCode: number;
  headers: http.IncomingHttpHeaders;
  setCookies: string[];
  bodySample: string;
  bytesRead: number;
  truncated: boolean;
}> {
  return new Promise((resolve, reject) => {
    const isHttps = url.protocol === "https:";
    const mod = isHttps ? https : http;
    const defaultPort = isHttps ? 443 : 80;
    const port = url.port ? Number(url.port) : defaultPort;

    if (port !== 80 && port !== 443) {
      reject(new Error("Only ports 80 and 443 are permitted."));
      return;
    }

    const req = mod.request(
      {
        host: resolved.hostname,
        hostname: resolved.hostname,
        port,
        path: `${url.pathname || "/"}${url.search || ""}`,
        method: "GET",
        servername: isHttps ? resolved.hostname : undefined,
        headers: {
          Host: url.host,
          "User-Agent": USER_AGENT,
          Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
          "Accept-Encoding": "identity",
          Connection: "close",
        },
        // Pin socket connection strictly to the SSRF-validated IP to prevent DNS rebinding
        lookup: (_host, opts, cb) => {
          if (opts && opts.all) {
            cb(
              null,
              [{ address: resolved.address, family: resolved.family }] as unknown as string,
              resolved.family
            );
          } else {
            cb(null, resolved.address, resolved.family);
          }
        },
        timeout: timeoutMs,
      },
      (res) => {
        const statusCode = res.statusCode ?? 0;
        const setCookies = Array.isArray(res.headers["set-cookie"])
          ? res.headers["set-cookie"].slice(0, 30)
          : res.headers["set-cookie"]
            ? [String(res.headers["set-cookie"])]
            : [];

        const chunks: Buffer[] = [];
        let total = 0;
        let truncated = false;

        // Avoid downloading full bodies on redirects
        if (statusCode >= 300 && statusCode < 400) {
          res.resume();
          resolve({
            statusCode,
            headers: res.headers,
            setCookies,
            bodySample: "",
            bytesRead: 0,
            truncated: false,
          });
          return;
        }

        res.on("data", (chunk: Buffer) => {
          if (total >= MAX_BODY_BYTES) {
            truncated = true;
            res.destroy();
            return;
          }
          const remaining = MAX_BODY_BYTES - total;
          if (chunk.length > remaining) {
            chunks.push(chunk.subarray(0, remaining));
            total += remaining;
            truncated = true;
            res.destroy();
            return;
          }
          chunks.push(chunk);
          total += chunk.length;
        });

        const finalize = () => {
          const buf = Buffer.concat(chunks);
          // Only decode HTML/text sample (capped at 64 KB for fast WASM fingerprinting)
          const ct = String(res.headers["content-type"] ?? "").toLowerCase();
          const isText =
            !ct || ct.includes("text/") || ct.includes("json") || ct.includes("xml") || ct.includes("javascript");
          const bodySample = isText ? buf.subarray(0, 64 * 1024).toString("utf8") : "";
          resolve({
            statusCode,
            headers: res.headers,
            setCookies,
            bodySample,
            bytesRead: total,
            truncated,
          });
        };

        res.once("end", finalize);
        res.once("close", finalize);
        res.once("error", () => finalize());
      }
    );

    req.on("timeout", () => {
      req.destroy(new Error("Target response timed out."));
    });
    req.on("error", (err) => {
      reject(err);
    });
    req.end();
  });
}

function flattenHeaders(raw: http.IncomingHttpHeaders): Record<string, string> {
  const out: Record<string, string> = {};
  let count = 0;
  for (const [k, v] of Object.entries(raw)) {
    if (k.toLowerCase() === "set-cookie" || v === undefined) continue;
    if (count >= 120) break;
    const val = Array.isArray(v) ? v.join(", ") : String(v);
    out[k.toLowerCase()] = val.slice(0, 2048);
    count += 1;
  }
  return out;
}

/**
 * Safely fetches a target URL while manually following at most MAX_REDIRECTS hops
 * and re-running full target validation + SSRF DNS checks on every single hop.
 */
export async function safeProbeUrl(startUrl: string): Promise<RawHttpProbeResult> {
  const startedAt = Date.now();
  const redirectChain: RedirectHop[] = [];
  let currentUrlStr = startUrl;

  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    const check = validateAndNormalizeTarget(currentUrlStr);
    if (!check.valid) {
      throw new Error(check.error ?? "Redirect destination failed validation.");
    }

    const parsed = new URL(check.normalizedUrl);
    const resolved = await resolveAndGuardHost(check.hostname);
    const res = await singlePinnedRequest(parsed, resolved, REQUEST_TIMEOUT_MS);

    redirectChain.push({ url: check.normalizedUrl, statusCode: res.statusCode });

    const isRedirect =
      res.statusCode >= 300 && res.statusCode < 400 && typeof res.headers.location === "string";

    if (isRedirect && hop < MAX_REDIRECTS) {
      const nextRaw = new URL(res.headers.location!, check.normalizedUrl).toString();
      currentUrlStr = nextRaw;
      continue;
    }

    return {
      finalUrl: check.normalizedUrl,
      isHttps: parsed.protocol === "https:",
      statusCode: res.statusCode,
      headers: flattenHeaders(res.headers),
      setCookies: res.setCookies,
      bodySample: res.bodySample,
      bytesRead: res.bytesRead,
      truncated: res.truncated,
      redirectChain,
      responseTimeMs: Date.now() - startedAt,
      resolved,
    };
  }

  throw new Error(`Exceeded maximum safe redirect depth (${MAX_REDIRECTS}).`);
}

/**
 * Lightweight passive check on plain HTTP (port 80) solely to observe whether
 * the target redirects visitors to HTTPS. Never fails the primary scan if port 80 is closed.
 */
export async function probeHttpToHttpsRedirect(
  hostname: string
): Promise<RedirectHop[]> {
  const chain: RedirectHop[] = [];
  let currentUrlStr = `http://${hostname}/`;

  try {
    for (let hop = 0; hop < 3; hop += 1) {
      const check = validateAndNormalizeTarget(currentUrlStr);
      if (!check.valid) break;
      const parsed = new URL(check.normalizedUrl);
      const resolved = await resolveAndGuardHost(check.hostname, 2500);
      const res = await singlePinnedRequest(parsed, resolved, 3500);
      chain.push({ url: check.normalizedUrl, statusCode: res.statusCode });

      if (
        res.statusCode >= 300 &&
        res.statusCode < 400 &&
        typeof res.headers.location === "string"
      ) {
        currentUrlStr = new URL(res.headers.location, check.normalizedUrl).toString();
        if (currentUrlStr.startsWith("https://")) {
          chain.push({ url: currentUrlStr, statusCode: 0 });
          break;
        }
        continue;
      }
      break;
    }
  } catch {
    // Port 80 may be intentionally closed or filtered; treat as unobserved
  }

  return chain;
}
