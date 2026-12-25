import { lookupPublicDns } from "@/lib/security/dns";
import { safeProbeUrl } from "@/lib/security/probe";
import { inspectTlsCertificate } from "@/lib/security/tls";
import { validateAndNormalizeTarget } from "@/lib/validation/target";

export type SafeguardVerdict = "safe" | "caution" | "danger";

export interface SafeguardReason {
  severity: "high" | "medium" | "low" | "good";
  code: string;
  title: string;
  detail: string;
}

export interface SafeguardResult {
  originalUrl: string;
  unwrappedUrl: string;
  unwrappedFrom: string | null;
  finalUrl: string;
  hostname: string;
  domain: string;
  verdict: SafeguardVerdict;
  riskScore: number; // 0 (safest) -> 100 (highest risk)
  summary: string;
  domainAgeDays: number | null;
  domainCreatedAt: string | null;
  redirectHops: number;
  redirectChain: Array<{ url: string; statusCode: number }>;
  isHttps: boolean;
  tlsTrusted: boolean | null;
  hasPasswordForm: boolean;
  isKnownSafeDomain: boolean;
  reasons: SafeguardReason[];
  checkedAt: string;
  engine: string;
}

const KNOWN_SAFE_EXACT_DOMAINS = new Set([
  "facebook.com",
  "messenger.com",
  "instagram.com",
  "whatsapp.com",
  "google.com",
  "gmail.com",
  "youtube.com",
  "apple.com",
  "microsoft.com",
  "github.com",
  "wikipedia.org",
  "linkedin.com",
  "x.com",
  "twitter.com",
  "amazon.com",
  "paypal.com",
  "bkash.com",
  "nagad.com.bd",
  "dutchbanglabank.com",
  "bracbank.com",
  "thecitybank.com",
  "daraz.com.bd",
  "pathao.com",
  "grameenphone.com",
  "robi.com.bd",
  "banglalink.net",
  "cloudflare.com",
  "vercel.com",
]);

const BRAND_DOMAINS: Array<{ brand: string; official: string[] }> = [
  { brand: "facebook", official: ["facebook.com", "fb.com", "fb.me", "facebook.net"] },
  { brand: "messenger", official: ["messenger.com"] },
  { brand: "instagram", official: ["instagram.com"] },
  { brand: "whatsapp", official: ["whatsapp.com", "wa.me"] },
  { brand: "google", official: ["google.com", "google.com.bd", "googleapis.com"] },
  { brand: "paypal", official: ["paypal.com"] },
  { brand: "microsoft", official: ["microsoft.com", "live.com", "office.com"] },
  { brand: "apple", official: ["apple.com", "icloud.com"] },
  { brand: "amazon", official: ["amazon.com"] },
  { brand: "netflix", official: ["netflix.com"] },
  { brand: "bkash", official: ["bkash.com"] },
  { brand: "nagad", official: ["nagad.com.bd"] },
  { brand: "rocket", official: ["dutchbanglabank.com"] },
  { brand: "upay", official: ["upaybd.com"] },
  { brand: "daraz", official: ["daraz.com.bd", "daraz.com"] },
  { brand: "pathao", official: ["pathao.com"] },
  { brand: "sslcommerz", official: ["sslcommerz.com"] },
  { brand: "bracbank", official: ["bracbank.com"] },
  { brand: "grameenphone", official: ["grameenphone.com"] },
];

const SHORTENER_HOSTS = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "fb.me",
  "rb.gy",
  "is.gd",
  "cutt.ly",
  "shorturl.at",
  "goo.gl",
  "ow.ly",
  "tiny.cc",
]);

const SUSPICIOUS_TLDS = new Set([
  "xyz",
  "top",
  "click",
  "loan",
  "zip",
  "mov",
  "gq",
  "tk",
  "ml",
  "cf",
  "ga",
  "buzz",
  "icu",
  "vip",
  "sbs",
  "cyou",
  "monster",
  "rest",
  "shop",
  "cfd",
  "work",
  "support",
]);

const PHISH_KEYWORDS = [
  "login",
  "signin",
  "verify",
  "secure",
  "account",
  "suspended",
  "locked",
  "bonus",
  "reward",
  "prize",
  "gift",
  "free-money",
  "claim",
  "urgent",
  "otp",
  "pin",
  "kyc",
  "update-info",
  "confirm",
  "cashback",
  "offer",
];

function deobfuscateHomoglyphs(input: string): string {
  return input
    .toLowerCase()
    .replace(/0/g, "o")
    .replace(/1/g, "l")
    .replace(/3/g, "e")
    .replace(/4/g, "a")
    .replace(/5/g, "s")
    .replace(/rn/g, "m")
    .replace(/vv/g, "w");
}

function levenshtein(a: string, b: string): number {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  const prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  const curr = new Array<number>(b.length + 1);
  for (let i = 1; i <= a.length; i += 1) {
    curr[0] = i;
    for (let j = 1; j <= b.length; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      curr[j] = Math.min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost);
    }
    for (let j = 0; j <= b.length; j += 1) prev[j] = curr[j];
  }
  return prev[b.length];
}

/**
 * Unwraps social media redirect wrappers such as Facebook's l.facebook.com/l.php?u=...
 * and Instagram/Messenger/YouTube outbound redirectors (up to 3 layers).
 */
export function unwrapSocialRedirect(rawUrl: string): {
  url: string;
  unwrappedFrom: string | null;
} {
  let current = rawUrl.trim();
  if (!/^https?:\/\//i.test(current)) {
    current = `https://${current}`;
  }
  let unwrappedFrom: string | null = null;

  for (let i = 0; i < 3; i += 1) {
    let parsed: URL;
    try {
      parsed = new URL(current);
    } catch {
      break;
    }
    const host = parsed.hostname.toLowerCase();

    if (
      host === "l.facebook.com" ||
      host === "lm.facebook.com" ||
      host === "web.facebook.com" ||
      host === "l.instagram.com" ||
      host === "l.messenger.com" ||
      (host.endsWith("facebook.com") && parsed.pathname.startsWith("/flx/warn"))
    ) {
      const nested = parsed.searchParams.get("u");
      if (nested && /^https?:\/\//i.test(nested)) {
        unwrappedFrom = unwrappedFrom ?? host;
        current = nested;
        continue;
      }
    }

    if (host.endsWith("youtube.com") && parsed.pathname === "/redirect") {
      const nested = parsed.searchParams.get("q");
      if (nested && /^https?:\/\//i.test(nested)) {
        unwrappedFrom = unwrappedFrom ?? host;
        current = nested;
        continue;
      }
    }

    break;
  }

  return { url: current, unwrappedFrom };
}

/**
 * Pure, synchronous URL heuristic analysis (mirrors the Kotlin on-device engine).
 */
export function evaluateUrlHeuristics(rawUrl: string): {
  score: number;
  reasons: SafeguardReason[];
  hostname: string;
  domain: string;
  normalizedUrl: string;
  isKnownSafeDomain: boolean;
  isShortener: boolean;
} {
  const reasons: SafeguardReason[] = [];
  let score = 0;

  let trimmed = rawUrl.trim();
  if (!/^https?:\/\//i.test(trimmed)) {
    trimmed = `https://${trimmed}`;
  }

  let parsed: URL | null = null;
  try {
    parsed = new URL(trimmed);
  } catch {
    return {
      score: 65,
      reasons: [
        {
          severity: "high",
          code: "invalid_url",
          title: "Malformed or unreadable URL",
          detail: "The link could not be parsed cleanly as a standard web address.",
        },
      ],
      hostname: "",
      domain: "",
      normalizedUrl: trimmed,
      isKnownSafeDomain: false,
      isShortener: false,
    };
  }

  if (parsed.username || parsed.password) {
    score += 45;
    reasons.push({
      severity: "high",
      code: "credential_trick",
      title: "Deceptive '@' symbol in URL",
      detail:
        "Attackers use fake text before '@' (e.g. https://facebook.com@evil.site) to disguise the real destination.",
    });
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, "");
  const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(":");
  if (isIp) {
    score += 40;
    reasons.push({
      severity: "high",
      code: "ip_literal",
      title: "Direct IP address instead of domain name",
      detail: "Legitimate consumer sites rarely send users to raw numeric IP addresses.",
    });
  }

  if (parsed.protocol === "http:") {
    score += 20;
    reasons.push({
      severity: "medium",
      code: "insecure_http",
      title: "Unencrypted HTTP link",
      detail: "Plain HTTP connections do not encrypt passwords or personal data in transit.",
    });
  }

  if (parsed.port && parsed.port !== "80" && parsed.port !== "443") {
    score += 20;
    reasons.push({
      severity: "medium",
      code: "unusual_port",
      title: `Non-standard web port (:${parsed.port})`,
      detail: "Legitimate public links almost always use standard ports 80 or 443.",
    });
  }

  const labels = hostname.split(".");
  const tld = labels[labels.length - 1] ?? "";
  const validated = validateAndNormalizeTarget(trimmed);
  const domain = validated.valid ? validated.domain : labels.slice(-2).join(".");
  const isKnownSafeDomain = KNOWN_SAFE_EXACT_DOMAINS.has(domain);
  const isShortener = SHORTENER_HOSTS.has(hostname) || SHORTENER_HOSTS.has(domain);

  if (hostname.includes("xn--")) {
    score += 35;
    reasons.push({
      severity: "high",
      code: "punycode_homograph",
      title: "Punycode / lookalike character domain detected",
      detail:
        "This domain uses encoded international characters (xn--), which can mimic trusted letters visually.",
    });
  }

  if (!isKnownSafeDomain) {
    if (SUSPICIOUS_TLDS.has(tld)) {
      score += 18;
      reasons.push({
        severity: "medium",
        code: "suspicious_tld",
        title: `Higher-risk top-level domain (.${tld})`,
        detail: `The .${tld} extension is frequently abused for short-lived scam or phishing links.`,
      });
    }

    if (isShortener) {
      score += 12;
      reasons.push({
        severity: "low",
        code: "url_shortener",
        title: "Shortened link hides destination",
        detail: "Always verify where a shortened link redirects before entering credentials.",
      });
    }

    if (labels.length >= 4) {
      score += 15;
      reasons.push({
        severity: "medium",
        code: "deep_subdomains",
        title: "Excessive subdomains in host",
        detail: `Observed ${labels.length} domain labels (${hostname}), sometimes used to push the real domain out of view.`,
      });
    }

    // Brand spoofing & typosquatting check
    const sld = domain.split(".")[0] ?? "";
    const normalizedSld = deobfuscateHomoglyphs(sld);
    const fullHostClean = deobfuscateHomoglyphs(hostname);
    const pathClean = `${parsed.pathname}${parsed.search}`.toLowerCase();

    for (const { brand, official } of BRAND_DOMAINS) {
      const isOfficial = official.some((o) => domain === o);
      if (isOfficial) continue;

      if (fullHostClean.includes(brand)) {
        score += 48;
        reasons.push({
          severity: "high",
          code: `brand_spoof_${brand}`,
          title: `Possible ${brand} impersonation`,
          detail: `This site is hosted on "${domain}", NOT the official ${brand} domain (${official[0]}), yet references "${brand}" in its hostname.`,
        });
        break;
      }

      if (
        normalizedSld.length >= 4 &&
        brand.length >= 5 &&
        levenshtein(normalizedSld, brand) === 1
      ) {
        score += 50;
        reasons.push({
          severity: "high",
          code: `typosquat_${brand}`,
          title: `Typosquatting alert: mimics ${brand}`,
          detail: `The domain "${domain}" closely resembles "${official[0]}" (single-character or lookalike trick).`,
        });
        break;
      }

      if (
        pathClean.includes(`/${brand}`) &&
        PHISH_KEYWORDS.some((kw) => fullHostClean.includes(kw) || pathClean.includes(kw))
      ) {
        score += 22;
        reasons.push({
          severity: "medium",
          code: `brand_lure_${brand}`,
          title: `Mentions ${brand} alongside account/offer keywords`,
          detail: `Unrelated domain "${domain}" combines "${brand}" with login or reward terms.`,
        });
        break;
      }
    }

    // Keyword urgency / scam lure check
    const matchedKeywords = PHISH_KEYWORDS.filter(
      (kw) => hostname.includes(kw) || pathClean.includes(kw)
    );
    if (matchedKeywords.length >= 2) {
      score += 22;
      reasons.push({
        severity: "medium",
        code: "phish_keywords",
        title: "Multiple urgency or credential keywords",
        detail: `Found keywords (${matchedKeywords.slice(0, 4).join(", ")}) commonly seen in scam lures.`,
      });
    } else if (matchedKeywords.length === 1 && !isShortener) {
      score += 8;
      reasons.push({
        severity: "low",
        code: "keyword_hint",
        title: "Contains login or reward keyword",
        detail: `Matched "${matchedKeywords[0]}" on an unverified domain.`,
      });
    }

    const hyphenCount = (hostname.match(/-/g) || []).length;
    if (hyphenCount >= 3) {
      score += 12;
      reasons.push({
        severity: "low",
        code: "many_hyphens",
        title: "Unusually hyphenated domain",
        detail: `Hostname contains ${hyphenCount} hyphens, a frequent indicator of throwaway lure domains.`,
      });
    }
  } else {
    reasons.push({
      severity: "good",
      code: "known_official_domain",
      title: "Verified well-known official domain",
      detail: `"${domain}" matches ReconForge's built-in list of major official platforms.`,
    });
  }

  return {
    score: Math.min(100, score),
    reasons,
    hostname,
    domain,
    normalizedUrl: validated.valid ? validated.normalizedUrl : parsed.toString(),
    isKnownSafeDomain,
    isShortener,
  };
}

/**
 * Queries public RDAP registry (rdap.org) to determine domain registration age.
 * Bounded to 3 seconds; fails gracefully if registry rate-limits or omits date.
 */
async function lookupDomainAge(
  domain: string
): Promise<{ ageDays: number | null; createdAt: string | null }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3000);
  try {
    const res = await fetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
      signal: controller.signal,
      headers: { Accept: "application/rdap+json, application/json" },
    });
    if (!res.ok) return { ageDays: null, createdAt: null };
    const data = (await res.json()) as {
      events?: Array<{ eventAction?: string; eventDate?: string }>;
    };
    const reg = data.events?.find((e) => e.eventAction === "registration");
    if (!reg?.eventDate) return { ageDays: null, createdAt: null };
    const ts = Date.parse(reg.eventDate);
    if (!Number.isFinite(ts)) return { ageDays: null, createdAt: null };
    const ageDays = Math.max(0, Math.floor((Date.now() - ts) / (1000 * 60 * 60 * 24)));
    return { ageDays, createdAt: reg.eventDate };
  } catch {
    return { ageDays: null, createdAt: null };
  } finally {
    clearTimeout(timer);
  }
}

export async function runSafeguardCheck(rawInput: string): Promise<SafeguardResult> {
  const { url: unwrappedUrl, unwrappedFrom } = unwrapSocialRedirect(rawInput);
  const heuristic = evaluateUrlHeuristics(unwrappedUrl);
  const reasons: SafeguardReason[] = [...heuristic.reasons];
  let riskScore = heuristic.score;

  if (unwrappedFrom) {
    reasons.unshift({
      severity: "low",
      code: "social_redirect_unwrapped",
      title: `Unwrapped redirect from ${unwrappedFrom}`,
      detail: `Original social link routed through ${unwrappedFrom}. Analyzing the real destination directly.`,
    });
  }

  let finalUrl = heuristic.normalizedUrl;
  let isHttps = finalUrl.startsWith("https://");
  let redirectChain: Array<{ url: string; statusCode: number }> = [];
  let tlsTrusted: boolean | null = null;
  let hasPasswordForm = false;
  let domainAgeDays: number | null = null;
  let domainCreatedAt: string | null = null;

  const targetValidation = validateAndNormalizeTarget(unwrappedUrl);
  if (targetValidation.valid) {
    const [probeRes, rdapRes, dnsRes] = await Promise.allSettled([
      safeProbeUrl(targetValidation.normalizedUrl),
      heuristic.isKnownSafeDomain
        ? Promise.resolve({ ageDays: null, createdAt: null })
        : lookupDomainAge(targetValidation.domain),
      lookupPublicDns(targetValidation.hostname, targetValidation.domain),
    ]);

    if (rdapRes.status === "fulfilled") {
      domainAgeDays = rdapRes.value.ageDays;
      domainCreatedAt = rdapRes.value.createdAt;
      if (domainAgeDays !== null) {
        if (domainAgeDays <= 14) {
          riskScore += 35;
          reasons.push({
            severity: "high",
            code: "very_new_domain",
            title: `Brand-new domain (${domainAgeDays} day(s) old)`,
            detail:
              "Scam and phishing domains are very frequently registered within the last two weeks.",
          });
        } else if (domainAgeDays <= 60) {
          riskScore += 18;
          reasons.push({
            severity: "medium",
            code: "young_domain",
            title: `Recently registered domain (${domainAgeDays} days old)`,
            detail: "Exercise extra caution before entering personal or payment information.",
          });
        } else if (domainAgeDays >= 365) {
          reasons.push({
            severity: "good",
            code: "established_domain",
            title: `Established domain (${Math.floor(domainAgeDays / 365)}+ yr old)`,
            detail: `Domain registered on ${domainCreatedAt?.slice(0, 10) ?? "unknown date"}.`,
          });
        }
      }
    }

    if (probeRes.status === "fulfilled") {
      const p = probeRes.value;
      finalUrl = p.finalUrl;
      isHttps = p.isHttps;
      redirectChain = p.redirectChain;

      // Re-run heuristic check if redirect landed on a different domain (e.g., bit.ly -> evil.xyz)
      const finalVal = validateAndNormalizeTarget(finalUrl);
      if (finalVal.valid && finalVal.domain !== targetValidation.domain) {
        const destCheck = evaluateUrlHeuristics(finalUrl);
        if (destCheck.score > 0 && !destCheck.isKnownSafeDomain) {
          riskScore = Math.max(riskScore, destCheck.score + 10);
          reasons.push({
            severity: destCheck.score >= 35 ? "high" : "medium",
            code: "cross_domain_redirect",
            title: `Redirects to a different domain (${finalVal.domain})`,
            detail: `Started at ${targetValidation.domain} and ended at ${finalVal.domain}.`,
          });
          for (const r of destCheck.reasons) {
            if (!reasons.some((existing) => existing.code === r.code)) {
              reasons.push(r);
            }
          }
        }
      }

      if (p.isHttps) {
        const tls = await inspectTlsCertificate(p.resolved.address, p.resolved.hostname, 443, 3000);
        if (tls.available) {
          tlsTrusted = tls.authorized;
          if (!tls.authorized) {
            riskScore += 30;
            reasons.push({
              severity: "high",
              code: "tls_untrusted",
              title: "Invalid or untrusted HTTPS certificate",
              detail: tls.authorizationError || "Certificate trust validation failed.",
            });
          } else {
            reasons.push({
              severity: "good",
              code: "tls_valid",
              title: "Valid HTTPS certificate",
              detail: `Encrypted with ${tls.protocol ?? "TLS"} (${tls.issuer ?? "Trusted CA"}).`,
            });
          }
        }
      } else {
        riskScore += 15;
      }

      // Passive HTML password-input detection on unverified domains
      if (!heuristic.isKnownSafeDomain && /type\s*=\s*["']?password/i.test(p.bodySample)) {
        hasPasswordForm = true;
        if (riskScore >= 18) {
          riskScore += 22;
          reasons.push({
            severity: "high",
            code: "password_form_on_suspicious_site",
            title: "Password login form on suspicious site",
            detail:
              "This unverified/risky page contains a password input field. Do NOT enter your Facebook, bank, or mobile wallet credentials here.",
          });
        } else {
          reasons.push({
            severity: "low",
            code: "password_form_present",
            title: "Page contains a login / password form",
            detail: "Confirm the domain spelling before entering any password or OTP.",
          });
        }
      }

      if (p.redirectChain.length >= 4) {
        riskScore += 12;
        reasons.push({
          severity: "low",
          code: "long_redirect_chain",
          title: `Long redirect chain (${p.redirectChain.length - 1} hops)`,
          detail: "Excessive redirects can be used to obscure the final destination.",
        });
      }
    } else {
      // Unreachable/blocked target
      const msg = probeRes.reason instanceof Error ? probeRes.reason.message : "";
      if (/blocked|restricted|private|local/i.test(msg)) {
        riskScore += 45;
        reasons.push({
          severity: "high",
          code: "ssrf_blocked_target",
          title: "Points to restricted or private network address",
          detail: "Legitimate public links should never point to local or internal IP addresses.",
        });
      }
    }

    if (dnsRes.status === "fulfilled" && dnsRes.value.A.length === 0 && dnsRes.value.AAAA.length === 0) {
      reasons.push({
        severity: "low",
        code: "no_dns_a",
        title: "No public IP record resolved",
        detail: "The domain did not return A/AAAA records during passive lookup.",
      });
    }
  }

  riskScore = Math.max(0, Math.min(100, riskScore));

  // Explicit verdict bands (calibrated to reduce false alarms!)
  const hasHighReason = reasons.some((r) => r.severity === "high");
  let verdict: SafeguardVerdict = "safe";
  let summary =
    "No obvious phishing, spoofing, or transport issues were detected. Still verify before entering passwords or OTPs.";

  if (riskScore >= 45 || hasHighReason) {
    verdict = "danger";
    summary =
      "High risk detected! This link shows strong signs of spoofing, phishing, or unsafe configuration. We strongly recommend going back.";
  } else if (riskScore >= 18) {
    verdict = "caution";
    summary =
      "Proceed with caution. Some signals look unusual (such as a new domain, redirect, or risky extension). Double-check before logging in.";
  }

  return {
    originalUrl: rawInput.trim(),
    unwrappedUrl,
    unwrappedFrom,
    finalUrl,
    hostname: heuristic.hostname,
    domain: heuristic.domain,
    verdict,
    riskScore,
    summary,
    domainAgeDays,
    domainCreatedAt,
    redirectHops: Math.max(0, redirectChain.length - 1),
    redirectChain,
    isHttps,
    tlsTrusted,
    hasPasswordForm,
    isKnownSafeDomain: heuristic.isKnownSafeDomain,
    reasons,
    checkedAt: new Date().toISOString(),
    engine: "reconforge-safeguard-1.0",
  };
}
