import { describe, expect, it } from "vitest";
import { evaluateUrlHeuristics, unwrapSocialRedirect } from "@/lib/security/safeguard";

describe("Safeguard link analyzer", () => {
  it("unwraps Facebook l.facebook.com redirect URLs", () => {
    const fbLink =
      "https://l.facebook.com/l.php?u=https%3A%2F%2Fbkash-bonus-claim.xyz%2Flogin&h=AT123";
    const unwrapped = unwrapSocialRedirect(fbLink);
    expect(unwrapped.unwrappedFrom).toBe("l.facebook.com");
    expect(unwrapped.url).toBe("https://bkash-bonus-claim.xyz/login");
  });

  it("flags typosquatting, brand impersonation, credentials trick, and punycode", () => {
    const typo = evaluateUrlHeuristics("https://faceb00k.com/login");
    expect(typo.score).toBeGreaterThanOrEqual(45);

    const bkashSpoof = evaluateUrlHeuristics("https://bkash-free-bonus.xyz/claim");
    expect(bkashSpoof.score).toBeGreaterThanOrEqual(45);
    expect(bkashSpoof.reasons.some((r) => r.code.startsWith("brand_spoof_bkash"))).toBe(true);

    const atTrick = evaluateUrlHeuristics("https://facebook.com@evil-login.top/verify");
    expect(atTrick.reasons.some((r) => r.code === "credential_trick")).toBe(true);
    expect(atTrick.score).toBeGreaterThanOrEqual(45);

    const puny = evaluateUrlHeuristics("https://xn--facebk-5va.com/");
    expect(puny.reasons.some((r) => r.code === "punycode_homograph")).toBe(true);
  });

  it("recognizes official verified domains as safe with score 0", () => {
    const safeFb = evaluateUrlHeuristics("https://www.facebook.com/");
    expect(safeFb.isKnownSafeDomain).toBe(true);
    expect(safeFb.score).toBe(0);

    const safeBkash = evaluateUrlHeuristics("https://www.bkash.com/");
    expect(safeBkash.isKnownSafeDomain).toBe(true);
    expect(safeBkash.score).toBe(0);
  });
});
