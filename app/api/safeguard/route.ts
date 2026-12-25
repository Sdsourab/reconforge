import { NextResponse } from "next/server";
import { z } from "zod";
import { checkRateLimit, getClientIpFromHeaders } from "@/lib/security/rateLimit";
import { runSafeguardCheck } from "@/lib/security/safeguard";

export const maxDuration = 20;

const safeguardRequestSchema = z.object({
  url: z.string().trim().min(1, "Please enter a link to inspect.").max(2048),
});

export async function GET() {
  return NextResponse.json(
    {
      status: "ok",
      service: "reconforge-safeguard",
      engine: "reconforge-safeguard-1.0",
    },
    { headers: { "Cache-Control": "no-store" } }
  );
}

export async function POST(request: Request) {
  const clientIp = getClientIpFromHeaders(request.headers);
  const rl = checkRateLimit(`sg:${clientIp}`, 30, 5 * 60 * 1000);
  if (!rl.allowed) {
    return NextResponse.json(
      { error: `Too many checks. Please retry in ${rl.retryAfterSeconds}s.` },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSeconds) } }
    );
  }

  let body: unknown;
  try {
    const raw = await request.text();
    if (raw.length > 4096) {
      return NextResponse.json({ error: "Payload too large." }, { status: 413 });
    }
    body = JSON.parse(raw);
  } catch {
    return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 });
  }

  const parsed = safeguardRequestSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: parsed.error.issues[0]?.message ?? "Invalid URL input." },
      { status: 400 }
    );
  }

  try {
    const result = await runSafeguardCheck(parsed.data.url);
    return NextResponse.json(result, {
      status: 200,
      headers: {
        "Cache-Control": "no-store",
        "X-ReconForge-Engine": "safeguard-1.0",
      },
    });
  } catch {
    return NextResponse.json(
      { error: "Unable to analyze this link right now." },
      { status: 500 }
    );
  }
}
