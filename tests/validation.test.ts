import { describe, expect, it } from "vitest";
import { validateAndNormalizeTarget, scanRequestSchema } from "@/lib/validation/target";
import { checkRateLimit } from "@/lib/security/rateLimit";

describe("Target validation & request schema", () => {
  it("normalizes bare domains and valid HTTPS URLs", () => {
    const a = validateAndNormalizeTarget("example.com");
    expect(a.valid).toBe(true);
    expect(a.normalizedUrl).toBe("https://example.com/");
    expect(a.hostname).toBe("example.com");

    const b = validateAndNormalizeTarget("https://sub.example.co.uk/test#hash");
    expect(b.valid).toBe(true);
    expect(b.domain).toBe("example.co.uk");
    expect(b.normalizedUrl).toBe("https://sub.example.co.uk/test");
  });

  it("rejects dangerous schemes, credentials, internal names, non-standard ports, and IPs", () => {
    const bad = [
      "",
      "localhost",
      "http://localhost/admin",
      "http://127.0.0.1",
      "http://169.254.169.254/latest/meta-data",
      "http://[::1]",
      "internal.local",
      "service.internal",
      "https://example.com:8443",
      "ftp://example.com",
      "javascript:alert(1)",
      "https://admin:secret@example.com",
      "not a url",
    ];
    for (const input of bad) {
      expect(validateAndNormalizeTarget(input).valid, `should reject ${input}`).toBe(false);
    }
  });

  it("requires explicit authorization confirmation", () => {
    expect(scanRequestSchema.safeParse({ target: "example.com", authorized: false }).success).toBe(false);
    expect(scanRequestSchema.safeParse({ target: "example.com", authorized: true }).success).toBe(true);
  });
});

describe("Rate limiter", () => {
  it("blocks requests beyond configured window limit", () => {
    const key = `test-ip-${Date.now()}`;
    expect(checkRateLimit(key, 2, 60_000).allowed).toBe(true);
    expect(checkRateLimit(key, 2, 60_000).allowed).toBe(true);
    const blocked = checkRateLimit(key, 2, 60_000);
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterSeconds).toBeGreaterThanOrEqual(1);
  });
});
