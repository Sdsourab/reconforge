package com.reconforge.safeguard

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

/**
 * Ultra-compact SharedPreferences store strictly bounded to keep phone storage
 * well under 32 KB total and avoid network wake-ups for repeated links.
 */
class SafeguardStore(context: Context) {

    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    var cloudCheckEnabled: Boolean
        get() = prefs.getBoolean(KEY_CLOUD_CHECK, true)
        set(value) = prefs.edit().putBoolean(KEY_CLOUD_CHECK, value).apply()

    var autoOpenSafe: Boolean
        get() = prefs.getBoolean(KEY_AUTO_OPEN_SAFE, true)
        set(value) = prefs.edit().putBoolean(KEY_AUTO_OPEN_SAFE, value).apply()

    data class HistoryEntry(val domain: String, val verdict: Verdict, val timestampMs: Long)

    fun getCached(domain: String): SafeguardAssessment? {
        if (domain.isBlank()) return null
        val raw = prefs.getString(KEY_CACHE, null) ?: return null
        return try {
            val map = JSONObject(raw)
            if (!map.has(domain)) return null
            val entry = map.getJSONObject(domain)
            val ts = entry.optLong("ts", 0L)
            val verdict = Verdict.valueOf(entry.optString("verdict", "CAUTION"))
            val ttl = if (verdict == Verdict.SAFE) SAFE_TTL_MS else RISK_TTL_MS
            if (System.currentTimeMillis() - ts > ttl) return null

            val reasons = mutableListOf<RiskReason>()
            val rArr = entry.optJSONArray("reasons") ?: JSONArray()
            for (i in 0 until rArr.length()) {
                val r = rArr.getJSONObject(i)
                reasons.add(
                    RiskReason(
                        r.optString("s", "low"),
                        r.optString("c", ""),
                        r.optString("t", ""),
                        r.optString("d", "")
                    )
                )
            }
            SafeguardAssessment(
                originalUrl = entry.optString("finalUrl", "https://$domain/"),
                unwrappedUrl = entry.optString("finalUrl", "https://$domain/"),
                unwrappedFrom = null,
                finalUrl = entry.optString("finalUrl", "https://$domain/"),
                hostname = domain,
                domain = domain,
                verdict = verdict,
                riskScore = entry.optInt("score", 0),
                summary = entry.optString("summary", ""),
                isKnownSafeDomain = entry.optBoolean("known", false),
                domainAgeDays = if (entry.has("age") && !entry.isNull("age")) entry.optInt("age") else null,
                redirectHops = entry.optInt("hops", 0),
                isCloudVerified = entry.optBoolean("cloud", false),
                reasons = reasons
            )
        } catch (_: Exception) {
            null
        }
    }

    fun putCache(result: SafeguardAssessment) {
        if (result.domain.isBlank()) return
        try {
            val map = JSONObject(prefs.getString(KEY_CACHE, "{}") ?: "{}")
            // Cap cache at 32 domains to keep storage tiny
            while (map.length() >= MAX_CACHE_ENTRIES) {
                var oldestKey: String? = null
                var oldestTs = Long.MAX_VALUE
                val keys = map.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    val t = map.optJSONObject(k)?.optLong("ts", 0L) ?: 0L
                    if (t < oldestTs) {
                        oldestTs = t
                        oldestKey = k
                    }
                }
                if (oldestKey != null) map.remove(oldestKey) else break
            }
            val rArr = JSONArray()
            for (r in result.reasons.take(6)) {
                rArr.put(
                    JSONObject()
                        .put("s", r.severity)
                        .put("c", r.code)
                        .put("t", r.title)
                        .put("d", r.detail.take(160))
                )
            }
            val entry = JSONObject()
                .put("ts", System.currentTimeMillis())
                .put("verdict", result.verdict.name)
                .put("score", result.riskScore)
                .put("summary", result.summary.take(180))
                .put("finalUrl", result.finalUrl.take(256))
                .put("known", result.isKnownSafeDomain)
                .put("hops", result.redirectHops)
                .put("cloud", result.isCloudVerified)
                .put("reasons", rArr)
            if (result.domainAgeDays != null) entry.put("age", result.domainAgeDays)

            map.put(result.domain, entry)
            prefs.edit().putString(KEY_CACHE, map.toString()).apply()
        } catch (_: Exception) {
            // Silently ignore cache errors; never crash interception
        }
    }

    fun recordHistory(domain: String, verdict: Verdict) {
        if (domain.isBlank()) return
        try {
            val arr = JSONArray(prefs.getString(KEY_HISTORY, "[]") ?: "[]")
            val next = JSONArray()
            next.put(
                JSONObject()
                    .put("d", domain.take(80))
                    .put("v", verdict.name)
                    .put("t", System.currentTimeMillis())
            )
            for (i in 0 until arr.length()) {
                if (next.length() >= MAX_HISTORY_ENTRIES) break
                val item = arr.optJSONObject(i) ?: continue
                if (item.optString("d") != domain) {
                    next.put(item)
                }
            }
            prefs.edit().putString(KEY_HISTORY, next.toString()).apply()
        } catch (_: Exception) {
            // Ignore
        }
    }

    fun getHistory(): List<HistoryEntry> {
        val raw = prefs.getString(KEY_HISTORY, null) ?: return emptyList()
        return try {
            val arr = JSONArray(raw)
            (0 until arr.length()).mapNotNull { idx ->
                val obj = arr.optJSONObject(idx) ?: return@mapNotNull null
                HistoryEntry(
                    obj.optString("d"),
                    Verdict.valueOf(obj.optString("v", "CAUTION")),
                    obj.optLong("t", 0L)
                )
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun estimateStorageBytes(): Int {
        val cacheBytes = (prefs.getString(KEY_CACHE, "") ?: "").toByteArray().size
        val histBytes = (prefs.getString(KEY_HISTORY, "") ?: "").toByteArray().size
        return cacheBytes + histBytes
    }

    fun clearData() {
        prefs.edit().remove(KEY_CACHE).remove(KEY_HISTORY).apply()
    }

    companion object {
        private const val PREFS_NAME = "reconforge_safeguard_prefs"
        private const val KEY_CLOUD_CHECK = "cloud_check_enabled"
        private const val KEY_AUTO_OPEN_SAFE = "auto_open_safe"
        private const val KEY_CACHE = "verdict_cache_v1"
        private const val KEY_HISTORY = "recent_history_v1"
        private const val MAX_CACHE_ENTRIES = 32
        private const val MAX_HISTORY_ENTRIES = 15
        private const val SAFE_TTL_MS = 24L * 60L * 60L * 1000L
        private const val RISK_TTL_MS = 6L * 60L * 60L * 1000L
    }
}
