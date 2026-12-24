import { NextResponse } from "next/server";
import { scanRequestSchema, validateAndNormalizeTarget } from "@/lib/validation/target";
import { checkRateLimit, getClientIpFromHeaders } from "@/lib/security/rateLimit";
import { probeHttpToHttpsRedirect, safeProbeUrl } from "@/lib/security/probe";
import { inspectTlsCertificate } from "@/lib/security/tls";
import { lookupPublicDns } from "@/lib/security/dns";
import { wasmAnalyzeResponse, wasmNormalizeTarget } from "@/lib/wasm/loader";
import type { ScanTelemetryResponse, TlsInfo } from "@/lib/types/scan";

export const maxDuration = 25;

export async function GET() {
  return NextResponse.json(
    {
      status: "ok",
      service: "reconforge-probe",
      engine: "nextjs-node-rust-wasm",
    },
    { headers: { "Cache-Control": "no-store" } }
  );
}

export async function POST(request: Request) {
  const startedAt = Date.now();

  // Enforce bounded sliding-window rate limiting
  const clientIp = getClientIpFromHeaders(request.headers);
  const rl = checkRateLimit(clientIp, 15, 5 * 60 * 1000);
  if (!rl.allowed) {
    return NextResponse.json(
      {
        error: `Rate limit exceeded. Please wait ${rl.retryAfterSeconds}s before scanning again.`,
      },
      {
        status: 429,
        headers: {
          "Retry-After": String(rl.retryAfterSeconds),
          "Cache-Control": "no-store",
        },
      }
    );
  }

  let body: unknown;
  try {
    const raw = await request.text();
    if (raw.length > 8192) {
      return NextResponse.json({ error: "Request body too large." }, { status: 413 });
    }
    body = JSON.parse(raw);
  } catch {
    return NextResponse.json({ error: "Invalid JSON request body." }, { status: 400 });
  }

  const parsed = scanRequestSchema.safeParse(body);
  if (!parsed.success) {
    const message = parsed.error.issues[0]?.message ?? "Invalid scan request.";
    return NextResponse.json({ error: message }, { status: 400 });
  }

  // Dual validation: TypeScript guard + Rust/WASM normalizer
  const tsCheck = validateAndNormalizeTarget(parsed.data.target);
  if (!tsCheck.valid) {
    return NextResponse.json({ error: tsCheck.error }, { status: 400 });
  }

  const wasmTarget = await wasmNormalizeTarget(parsed.data.target);
  if (!wasmTarget.valid) {
    return NextResponse.json(
      { error: wasmTarget.error ?? "Target rejected by Rust/WASM validator." },
      { status: 400 }
    );
  }

  try {
    // Run primary safe probe, HTTP->HTTPS upgrade check, and passive DNS in parallel
    const [primary, httpRedirectChain, dns] = await Promise.all([
      safeProbeUrl(wasmTarget.normalizedUrl),
      probeHttpToHttpsRedirect(wasmTarget.hostname),
      lookupPublicDns(wasmTarget.hostname, wasmTarget.domain),
    ]);

    // Inspect TLS certificate on the final SSRF-validated IP if HTTPS
    let tls: TlsInfo = {
      available: false,
      authorized: false,
      authorizationError: null,
      protocol: null,
      cipher: null,
      subject: null,
      issuer: null,
      validFrom: null,
      validTo: null,
      daysRemaining: null,
      sanCount: 0,
      error: primary.isHttps ? null : "Target did not finish on HTTPS.",
    };
    if (primary.isHttps) {
      const finalPort = new URL(primary.finalUrl).port ? Number(new URL(primary.finalUrl).port) : 443;
      tls = await inspectTlsCertificate(
        primary.resolved.address,
        primary.resolved.hostname,
        finalPort
      );
    }

    const httpProbeFinalUrl =
      httpRedirectChain.length > 0
        ? httpRedirectChain[httpRedirectChain.length - 1].url
        : null;

    // Run Rust/WASM response analysis engine server-side
    const wasmAnalysis = await wasmAnalyzeResponse({
      isHttps: primary.isHttps,
      headers: primary.headers,
      setCookies: primary.setCookies,
      bodySample: primary.bodySample,
      redirectChain: primary.redirectChain,
      httpProbeFinalUrl,
    });

    const response: ScanTelemetryResponse = {
      target: wasmTarget.normalizedUrl,
      hostname: wasmTarget.hostname,
      domain: wasmTarget.domain,
      finalUrl: primary.finalUrl,
      isHttps: primary.isHttps,
      statusCode: primary.statusCode,
      responseTimeMs: primary.responseTimeMs,
      probeDurationMs: Date.now() - startedAt,
      bytesRead: primary.bytesRead,
      truncated: primary.truncated,
      scannedAt: new Date().toISOString(),
      headers: primary.headers,
      redirectChain: primary.redirectChain,
      httpRedirectChain,
      tls,
      dns,
      wasmAnalysis,
      serverEngine: "nextjs-node-rust-wasm",
    };

    return NextResponse.json(response, {
      status: 200,
      headers: {
        "Cache-Control": "no-store",
        "X-ReconForge-Engine": "nextjs-rust-wasm",
      },
    });
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : "Scan failed.";
    // Surface safe validation/SSRF messages, keep unexpected errors generic
    const safeMsg =
      /blocked|restricted|private|local|redirect|timed out|resolve|port|scheme|credentials|invalid|maximum/i.test(
        rawMsg
      )
        ? rawMsg
        : "Unable to complete reconnaissance probe for this target.";
    return NextResponse.json(
      { error: safeMsg },
      { status: 422, headers: { "Cache-Control": "no-store" } }
    );
  }
}
