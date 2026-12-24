import { describe, expect, it } from "vitest";
import { wasmAnalyzeResponse, wasmNormalizeTarget, wasmSha256 } from "@/lib/wasm/loader";

describe("Rust -> WebAssembly integration", () => {
  it("normalizes valid targets and rejects unsafe targets via WASM", async () => {
    const good = await wasmNormalizeTarget("Example.COM/app#sec");
    expect(good.valid).toBe(true);
    expect(good.normalizedUrl).toBe("https://example.com/app");
    expect(good.hostname).toBe("example.com");

    const bad = await wasmNormalizeTarget("http://169.254.169.254/latest/meta-data/");
    expect(bad.valid).toBe(false);
    expect(bad.error).toBeTruthy();
  });

  it("computes exact SHA-256 NIST vector in Rust/WASM", async () => {
    const digest = await wasmSha256("abc");
    expect(digest).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  });

  it("parses headers, disclosures, cookies, CORS, fingerprints, and redirects in Rust/WASM", async () => {
    const out = await wasmAnalyzeResponse({
      isHttps: true,
      headers: {
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "x-content-type-options": "nosniff",
        server: "nginx/1.24.0",
        "access-control-allow-origin": "*",
        "x-vercel-id": "iad1::test",
      },
      setCookies: ["sid=123; HttpOnly"],
      bodySample: '<script src="/_next/static/chunks/app.js"></script>',
      redirectChain: [
        { url: "http://example.com/", statusCode: 301 },
        { url: "https://example.com/", statusCode: 200 },
      ],
      httpProbeFinalUrl: "https://example.com/",
    });

    expect(out.engine).toBe("rust-wasm-1.0");
    expect(out.headerSha256).toHaveLength(64);
    expect(out.securityHeaders).toHaveLength(8);
    expect(out.disclosures.some((d) => d.hasVersion)).toBe(true);
    expect(out.cookies[0].secure).toBe(false);
    expect(out.cors.status).toBe("warning");
    expect(out.technologies.some((t) => t.name === "Vercel")).toBe(true);
    expect(out.redirectSummary.httpRedirectsToHttps).toBe(true);
  });
});
