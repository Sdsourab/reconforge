package com.reconforge.safeguard

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.util.TypedValue
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast

/**
 * Event-driven link interceptor and Share-to-Scan activity.
 * Runs instant on-device analysis (<1ms), checks bounded cache, and optionally
 * runs a single short-lived HTTPS Deep Cloud Check before exiting cleanly.
 */
class LinkGuardActivity : Activity() {

    private lateinit var store: SafeguardStore
    private lateinit var statusBanner: LinearLayout
    private lateinit var verdictTitle: TextView
    private lateinit var verdictSummary: TextView
    private lateinit var scoreBadge: TextView
    private lateinit var destinationText: TextView
    private lateinit var cloudStatusText: TextView
    private lateinit var reasonsContainer: LinearLayout
    private lateinit var primaryBtn: Button
    private lateinit var secondaryBtn: Button

    @Volatile
    private var cancelled = false
    private var currentAssessment: SafeguardAssessment? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = SafeguardStore(this)
        setContentView(buildUi())

        val targetUrl = extractTargetUrl(intent)
        if (targetUrl == null) {
            Toast.makeText(this, "No valid web link found.", Toast.LENGTH_SHORT).show()
            finish()
            return
        }

        // Tier-1 instant on-device check (<1ms)
        val offline = UrlSafeguardEngine.analyzeOffline(targetUrl)

        // Zero-annoyance fast path for verified official safe domains (no spoof/http flags)
        if (
            intent.getStringExtra(EXTRA_MANUAL_URL) == null &&
            store.autoOpenSafe &&
            offline.isKnownSafeDomain &&
            offline.verdict == Verdict.SAFE &&
            offline.unwrappedFrom == null
        ) {
            store.recordHistory(offline.domain, Verdict.SAFE)
            BrowserLauncher.openExternally(this, offline.finalUrl)
            finish()
            return
        }

        // Check bounded local cache (saves battery & mobile data)
        val cached = if (offline.domain.isNotEmpty()) store.getCached(offline.domain) else null
        val initial = if (cached != null && cached.riskScore >= offline.riskScore) {
            cached.copy(
                originalUrl = offline.originalUrl,
                unwrappedUrl = offline.unwrappedUrl,
                unwrappedFrom = offline.unwrappedFrom,
                finalUrl = offline.finalUrl
            )
        } else {
            offline
        }
        renderAssessment(initial, loadingCloud = store.cloudCheckEnabled && cached == null)
        if (initial.domain.isNotEmpty()) {
            store.recordHistory(initial.domain, initial.verdict)
        }

        // Tier-2 Deep Cloud Check (RDAP domain age, redirect unrolling, TLS, password form)
        if (store.cloudCheckEnabled && cached == null) {
            Thread {
                val cloud = CloudScanner.checkUrl(offline.unwrappedUrl)
                if (cancelled) return@Thread
                runOnUiThread {
                    if (cancelled || isFinishing) return@runOnUiThread
                    if (cloud != null) {
                        val merged = mergeAssessments(offline, cloud)
                        store.putCache(merged)
                        if (merged.domain.isNotEmpty()) {
                            store.recordHistory(merged.domain, merged.verdict)
                        }
                        renderAssessment(merged, loadingCloud = false)
                    } else {
                        cloudStatusText.text = "Offline check active (cloud unavailable)."
                    }
                }
            }.start()
        }
    }

    override fun onDestroy() {
        cancelled = true
        super.onDestroy()
    }

    private fun extractTargetUrl(intent: Intent?): String? {
        intent ?: return null
        intent.getStringExtra(EXTRA_MANUAL_URL)?.let { return UrlSafeguardEngine.extractFirstUrl(it) }
        intent.dataString?.let { return UrlSafeguardEngine.extractFirstUrl(it) }
        if (intent.action == Intent.ACTION_SEND) {
            val shared = intent.getStringExtra(Intent.EXTRA_TEXT)
            return UrlSafeguardEngine.extractFirstUrl(shared)
        }
        return null
    }

    private fun mergeAssessments(local: SafeguardAssessment, cloud: SafeguardAssessment): SafeguardAssessment {
        val stricterVerdict = when {
            local.verdict == Verdict.DANGER || cloud.verdict == Verdict.DANGER -> Verdict.DANGER
            local.verdict == Verdict.CAUTION || cloud.verdict == Verdict.CAUTION -> Verdict.CAUTION
            else -> Verdict.SAFE
        }
        val combinedScore = maxOf(local.riskScore, cloud.riskScore)
        val mergedReasons = (cloud.reasons + local.reasons).distinctBy { it.code }.take(8)
        return cloud.copy(
            unwrappedFrom = cloud.unwrappedFrom ?: local.unwrappedFrom,
            verdict = stricterVerdict,
            riskScore = combinedScore,
            summary = if (stricterVerdict == local.verdict && local.riskScore > cloud.riskScore) local.summary else cloud.summary,
            reasons = mergedReasons,
            isCloudVerified = true
        )
    }

    private fun renderAssessment(a: SafeguardAssessment, loadingCloud: Boolean) {
        currentAssessment = a

        val (bgHex, strokeHex, titleHex, headline) = when (a.verdict) {
            Verdict.DANGER -> Quad("#290E12", "#EF4444", "#FCA5A5", "HIGH RISK — STOP!")
            Verdict.CAUTION -> Quad("#271B09", "#F59E0B", "#FCD34D", "CAUTION — CHECK FIRST")
            Verdict.SAFE -> Quad("#092114", "#22C55E", "#86EFAC", "LOOKS SAFE")
        }

        statusBanner.background = cardBg(bgHex, strokeHex, strokeWidthDp = 2)
        verdictTitle.text = headline
        verdictTitle.setTextColor(Color.parseColor(titleHex))
        verdictSummary.text = a.summary
        scoreBadge.text = "Risk Score: ${a.riskScore}/100" +
            (if (a.domainAgeDays != null) "  •  Domain Age: ${a.domainAgeDays}d" else "") +
            (if (a.redirectHops > 0) "  •  Hops: ${a.redirectHops}" else "")

        val destPrefix = if (a.unwrappedFrom != null) "Unwrapped from ${a.unwrappedFrom}:\n" else ""
        destinationText.text = "$destPrefix${a.finalUrl}"

        cloudStatusText.text = when {
            loadingCloud -> "Checking domain age, redirects & TLS…"
            a.isCloudVerified -> "Verified by on-device + ReconForge Cloud"
            else -> "Checked offline on-device (<1 ms)"
        }

        reasonsContainer.removeAllViews()
        for (r in a.reasons) {
            val item = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                background = cardBg("#0E141D", "#1F2B3D")
                setPadding(dp(12), dp(10), dp(12), dp(10))
            }
            val color = when (r.severity) {
                "high" -> "#FCA5A5"
                "medium" -> "#FCD34D"
                "good" -> "#86EFAC"
                else -> "#7DD3FC"
            }
            item.addView(TextView(this).apply {
                text = "[${r.severity.uppercase()}] ${r.title}"
                textSize = 12f
                setTypeface(null, Typeface.BOLD)
                setTextColor(Color.parseColor(color))
            })
            item.addView(TextView(this).apply {
                text = r.detail
                textSize = 12f
                setTextColor(Color.parseColor("#B0BDCD"))
                setPadding(0, dp(3), 0, 0)
            })
            reasonsContainer.addView(item, lpMarginBottom(8))
        }

        if (a.verdict == Verdict.SAFE) {
            primaryBtn.text = "OPEN IN BROWSER"
            primaryBtn.background = pillBg("#22C55E")
            primaryBtn.setTextColor(Color.parseColor("#04140B"))
            primaryBtn.setOnClickListener {
                BrowserLauncher.openExternally(this, a.finalUrl)
                finish()
            }
            secondaryBtn.text = "Cancel / Go Back"
            secondaryBtn.setOnClickListener { finish() }
        } else {
            primaryBtn.text = "BACK TO SAFETY"
            primaryBtn.background = pillBg("#22C55E")
            primaryBtn.setTextColor(Color.parseColor("#04140B"))
            primaryBtn.setOnClickListener { finish() }

            secondaryBtn.text = if (a.verdict == Verdict.DANGER) {
                "Proceed at My Own Risk"
            } else {
                "Continue to Site Anyway"
            }
            secondaryBtn.setOnClickListener {
                if (a.verdict == Verdict.DANGER) {
                    AlertDialog.Builder(this)
                        .setTitle("Are you sure?")
                        .setMessage(
                            "ReconForge detected serious risk signals for \"${a.domain}\". " +
                                "Do NOT enter your Facebook password, OTP, or bKash/bank PIN on this site."
                        )
                        .setNegativeButton("Stay Safe", null)
                        .setPositiveButton("Open Anyway") { _, _ ->
                            BrowserLauncher.openExternally(this, a.finalUrl)
                            finish()
                        }
                        .show()
                } else {
                    BrowserLauncher.openExternally(this, a.finalUrl)
                    finish()
                }
            }
        }
    }

    private fun buildUi(): View {
        val scroll = ScrollView(this).apply {
            setBackgroundColor(Color.parseColor("#080C12"))
            isFillViewport = true
        }
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(22), dp(16), dp(26))
        }
        scroll.addView(root)

        root.addView(TextView(this).apply {
            text = "ReconForge Safeguard"
            textSize = 14f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#38BDF8"))
        })

        statusBanner = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(16), dp(16), dp(16))
        }
        verdictTitle = TextView(this).apply {
            textSize = 20f
            setTypeface(null, Typeface.BOLD)
        }
        verdictSummary = TextView(this).apply {
            textSize = 13f
            setTextColor(Color.parseColor("#E2E8F0"))
            setPadding(0, dp(6), 0, 0)
        }
        scoreBadge = TextView(this).apply {
            textSize = 12f
            setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
            setTextColor(Color.parseColor("#CBD5E1"))
            setPadding(0, dp(8), 0, 0)
        }
        statusBanner.addView(verdictTitle)
        statusBanner.addView(verdictSummary)
        statusBanner.addView(scoreBadge)
        root.addView(statusBanner, lpMarginTop(10))

        // Destination card
        val destCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = cardBg("#0E141D", "#1F2B3D")
            setPadding(dp(12), dp(10), dp(12), dp(10))
        }
        destCard.addView(TextView(this).apply {
            text = "DESTINATION URL"
            textSize = 10f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#66758A"))
        })
        destinationText = TextView(this).apply {
            textSize = 12f
            setTypeface(Typeface.MONOSPACE)
            setTextColor(Color.parseColor("#7DD3FC"))
            setPadding(0, dp(4), 0, 0)
        }
        cloudStatusText = TextView(this).apply {
            textSize = 11f
            setTextColor(Color.parseColor("#98A6B8"))
            setPadding(0, dp(6), 0, 0)
        }
        destCard.addView(destinationText)
        destCard.addView(cloudStatusText)
        root.addView(destCard, lpMarginTop(12))

        // Primary & Secondary buttons
        primaryBtn = Button(this).apply {
            textSize = 14f
            setTypeface(null, Typeface.BOLD)
        }
        secondaryBtn = Button(this).apply {
            textSize = 12f
            setTextColor(Color.parseColor("#CBD5E1"))
            background = cardBg("#0E141D", "#2D3D54")
        }
        root.addView(primaryBtn, lpMarginTop(14, height = dp(48)))
        root.addView(secondaryBtn, lpMarginTop(8, height = dp(42)))

        // Signals
        root.addView(TextView(this).apply {
            text = "Why This Verdict?"
            textSize = 13f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#EEF2F7"))
            setPadding(0, dp(16), 0, dp(8))
        })
        reasonsContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        root.addView(reasonsContainer)

        return scroll
    }

    private data class Quad(val bg: String, val stroke: String, val titleColor: String, val title: String)

    private fun dp(v: Int): Int = TypedValue.applyDimension(
        TypedValue.COMPLEX_UNIT_DIP, v.toFloat(), resources.displayMetrics
    ).toInt()

    private fun cardBg(fillHex: String, strokeHex: String, strokeWidthDp: Int = 1): GradientDrawable =
        GradientDrawable().apply {
            setColor(Color.parseColor(fillHex))
            setStroke(dp(strokeWidthDp), Color.parseColor(strokeHex))
            cornerRadius = dp(12).toFloat()
        }

    private fun pillBg(fillHex: String): GradientDrawable =
        GradientDrawable().apply {
            setColor(Color.parseColor(fillHex))
            cornerRadius = dp(12).toFloat()
        }

    private fun lpMarginTop(topDp: Int, height: Int = LinearLayout.LayoutParams.WRAP_CONTENT): LinearLayout.LayoutParams =
        LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, height).apply {
            topMargin = dp(topDp)
        }

    private fun lpMarginBottom(bottomDp: Int): LinearLayout.LayoutParams =
        LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { bottomMargin = dp(bottomDp) }

    companion object {
        const val EXTRA_MANUAL_URL = "com.reconforge.safeguard.MANUAL_URL"
    }
}
