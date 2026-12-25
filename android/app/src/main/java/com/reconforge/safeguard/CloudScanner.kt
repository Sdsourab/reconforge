package com.reconforge.safeguard

import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets

/**
 * Lightweight HTTPS-only client for ReconForge's live /api/safeguard endpoint.
 * Uses tight timeouts (3.5s connect, 4s read) so mobile radio shuts down quickly.
 */
object CloudScanner {

    private const val ENDPOINT = "https://reconforge-beta.vercel.app/api/safeguard"
    private const val CONNECT_TIMEOUT_MS = 3500
    private const val READ_TIMEOUT_MS = 4000
    private const val MAX_RESPONSE_CHARS = 65536

    fun checkUrl(urlToCheck: String): SafeguardAssessment? {
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(ENDPOINT).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
                useCaches = false
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
                setRequestProperty("Accept", "application/json")
                setRequestProperty("User-Agent", "ReconForge-Safeguard-Android/1.0")
            }

            val payload = JSONObject().put("url", urlToCheck).toString()
            OutputStreamWriter(conn.outputStream, StandardCharsets.UTF_8).use { writer ->
                writer.write(payload)
                writer.flush()
            }

            if (conn.responseCode !in 200..299) return null

            val body = BufferedReader(InputStreamReader(conn.inputStream, StandardCharsets.UTF_8)).use { reader ->
                val sb = StringBuilder()
                val buf = CharArray(2048)
                while (sb.length < MAX_RESPONSE_CHARS) {
                    val n = reader.read(buf)
                    if (n <= 0) break
                    sb.append(buf, 0, n)
                }
                sb.toString()
            }

            val json = JSONObject(body)
            val verdict = when (json.optString("verdict")) {
                "danger" -> Verdict.DANGER
                "caution" -> Verdict.CAUTION
                else -> Verdict.SAFE
            }

            val reasons = mutableListOf<RiskReason>()
            val rArr = json.optJSONArray("reasons") ?: JSONArray()
            for (i in 0 until rArr.length()) {
                val r = rArr.optJSONObject(i) ?: continue
                reasons.add(
                    RiskReason(
                        r.optString("severity", "low"),
                        r.optString("code", ""),
                        r.optString("title", ""),
                        r.optString("detail", "")
                    )
                )
            }

            SafeguardAssessment(
                originalUrl = json.optString("originalUrl", urlToCheck),
                unwrappedUrl = json.optString("unwrappedUrl", urlToCheck),
                unwrappedFrom = if (json.isNull("unwrappedFrom")) null else json.optString("unwrappedFrom"),
                finalUrl = json.optString("finalUrl", urlToCheck),
                hostname = json.optString("hostname", ""),
                domain = json.optString("domain", ""),
                verdict = verdict,
                riskScore = json.optInt("riskScore", 0),
                summary = json.optString("summary", ""),
                isKnownSafeDomain = json.optBoolean("isKnownSafeDomain", false),
                domainAgeDays = if (json.has("domainAgeDays") && !json.isNull("domainAgeDays")) json.optInt("domainAgeDays") else null,
                redirectHops = json.optInt("redirectHops", 0),
                isCloudVerified = true,
                reasons = reasons
            )
        } catch (_: Exception) {
            null
        } finally {
            conn?.disconnect()
        }
    }
}
