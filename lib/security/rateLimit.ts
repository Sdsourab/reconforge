interface BucketEntry {
  timestamps: number[];
}

const MAX_KEYS = 2000;
const store = new Map<string, BucketEntry>();

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfterSeconds: number;
}

/**
 * Bounded in-memory sliding-window limiter suitable for single-instance protection.
 * For distributed multi-region enforcement, pair with Vercel Firewall or Redis.
 */
export function checkRateLimit(
  clientKey: string,
  limit = 15,
  windowMs = 5 * 60 * 1000
): RateLimitResult {
  const now = Date.now();
  const cutoff = now - windowMs;

  if (store.size > MAX_KEYS) {
    for (const [k, entry] of store.entries()) {
      const fresh = entry.timestamps.filter((t) => t > cutoff);
      if (fresh.length === 0) {
        store.delete(k);
      } else {
        entry.timestamps = fresh;
      }
    }
    if (store.size > MAX_KEYS) {
      const firstKey = store.keys().next().value;
      if (firstKey) store.delete(firstKey);
    }
  }

  const entry = store.get(clientKey) ?? { timestamps: [] };
  entry.timestamps = entry.timestamps.filter((t) => t > cutoff);

  if (entry.timestamps.length >= limit) {
    const oldest = entry.timestamps[0];
    const retryAfterSeconds = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
    store.set(clientKey, entry);
    return { allowed: false, remaining: 0, retryAfterSeconds };
  }

  entry.timestamps.push(now);
  store.set(clientKey, entry);
  return {
    allowed: true,
    remaining: Math.max(0, limit - entry.timestamps.length),
    retryAfterSeconds: 0,
  };
}

export function getClientIpFromHeaders(headers: Headers): string {
  const xff = headers.get("x-forwarded-for");
  if (xff) {
    return xff.split(",")[0].trim().slice(0, 64) || "unknown";
  }
  return headers.get("x-real-ip")?.trim().slice(0, 64) || "unknown";
}
