package com.reconforge.safeguard

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.provider.Settings
import android.text.InputType
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast

class MainActivity : Activity() {

    private lateinit var store: SafeguardStore
    private lateinit var historyContainer: LinearLayout
    private lateinit var storageLabel: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = SafeguardStore(this)
        setContentView(buildUi())
    }

    override fun onResume() {
        super.onResume()
        refreshStatsAndHistory()
    }

    private fun dp(value: Int): Int = TypedValue.applyDimension(
        TypedValue.COMPLEX_UNIT_DIP, value.toFloat(), resources.displayMetrics
    ).toInt()

    private fun cardBg(fillHex: String = "#0E141D", strokeHex: String = "#1F2B3D"): GradientDrawable =
        GradientDrawable().apply {
            setColor(Color.parseColor(fillHex))
            setStroke(dp(1), Color.parseColor(strokeHex))
            cornerRadius = dp(14).toFloat()
        }

    private fun pillBg(fillHex: String): GradientDrawable =
        GradientDrawable().apply {
            setColor(Color.parseColor(fillHex))
            cornerRadius = dp(10).toFloat()
        }

    private fun buildUi(): View {
        val scroll = ScrollView(this).apply {
            setBackgroundColor(Color.parseColor("#080C12"))
            isFillViewport = true
        }
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(20), dp(16), dp(28))
        }
        scroll.addView(root)

        // Header
        val title = TextView(this).apply {
            text = "ReconForge Guard"
            textSize = 24f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#EEF2F7"))
        }
        val subtitle = TextView(this).apply {
            text = "Ultra-light link & Facebook phishing protection"
            textSize = 13f
            setTextColor(Color.parseColor("#98A6B8"))
            setPadding(0, dp(4), 0, dp(14))
        }
        root.addView(title)
        root.addView(subtitle)

        // Battery & Storage efficiency badge card
        val efficiencyCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = cardBg("#0D1924", "#1D405D")
            setPadding(dp(14), dp(12), dp(14), dp(12))
        }
        efficiencyCard.addView(TextView(this).apply {
            text = "LOW BATTERY & STORAGE MODE"
            textSize = 11f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#38BDF8"))
        })
        storageLabel = TextView(this).apply {
            textSize = 12f
            setTextColor(Color.parseColor("#C7D6E6"))
            setPadding(0, dp(4), 0, 0)
        }
        efficiencyCard.addView(storageLabel)
        root.addView(efficiencyCard, lpMarginBottom(14))

        // Manual Link Checker
        val checkCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = cardBg()
            setPadding(dp(14), dp(14), dp(14), dp(14))
        }
        checkCard.addView(TextView(this).apply {
            text = "Check Any Link"
            textSize = 15f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#EEF2F7"))
        })
        val urlInput = EditText(this).apply {
            hint = "Paste Facebook or suspicious link..."
            setHintTextColor(Color.parseColor("#66758A"))
            setTextColor(Color.parseColor("#EEF2F7"))
            textSize = 13f
            inputType = InputType.TYPE_TEXT_VARIATION_URI
            background = cardBg("#080C12", "#2D3D54")
            setPadding(dp(12), dp(10), dp(12), dp(10))
            isSingleLine = true
        }
        val checkBtn = Button(this).apply {
            text = "ANALYZE LINK"
            textSize = 13f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#04140B"))
            background = pillBg("#22C55E")
            setOnClickListener {
                val url = UrlSafeguardEngine.extractFirstUrl(urlInput.text?.toString())
                if (url == null) {
                    Toast.makeText(this@MainActivity, "Please paste a valid link.", Toast.LENGTH_SHORT).show()
                    return@setOnClickListener
                }
                startActivity(
                    Intent(this@MainActivity, LinkGuardActivity::class.java).apply {
                        action = Intent.ACTION_VIEW
                        putExtra(LinkGuardActivity.EXTRA_MANUAL_URL, url)
                    }
                )
            }
        }
        checkCard.addView(urlInput, lpMarginTop(10))
        checkCard.addView(checkBtn, lpMarginTop(10, height = dp(44)))
        root.addView(checkCard, lpMarginBottom(14))

        // Controls Card
        val controlsCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = cardBg()
            setPadding(dp(14), dp(14), dp(14), dp(14))
        }
        controlsCard.addView(TextView(this).apply {
            text = "Protection Settings"
            textSize = 15f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#EEF2F7"))
        })

        val cloudSwitch = Switch(this).apply {
            text = "Deep Cloud Check (domain age, redirects, TLS)"
            isChecked = store.cloudCheckEnabled
            setTextColor(Color.parseColor("#DCE4EE"))
            textSize = 13f
            setOnCheckedChangeListener { _, checked -> store.cloudCheckEnabled = checked }
        }
        val autoSwitch = Switch(this).apply {
            text = "Auto-open verified safe official domains"
            isChecked = store.autoOpenSafe
            setTextColor(Color.parseColor("#DCE4EE"))
            textSize = 13f
            setOnCheckedChangeListener { _, checked -> store.autoOpenSafe = checked }
        }
        val defaultBtn = Button(this).apply {
            text = "SET AS DEFAULT LINK GUARD"
            textSize = 12f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#06111C"))
            background = pillBg("#38BDF8")
            setOnClickListener {
                try {
                    startActivity(Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS))
                } catch (_: Exception) {
                    Toast.makeText(
                        this@MainActivity,
                        "Open Settings → Apps → Default apps → Browser app",
                        Toast.LENGTH_LONG
                    ).show()
                }
            }
        }
        controlsCard.addView(cloudSwitch, lpMarginTop(10))
        controlsCard.addView(autoSwitch, lpMarginTop(8))
        controlsCard.addView(defaultBtn, lpMarginTop(12, height = dp(42)))
        root.addView(controlsCard, lpMarginBottom(14))

        // Facebook setup card
        val fbCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = cardBg()
            setPadding(dp(14), dp(14), dp(14), dp(14))
        }
        fbCard.addView(TextView(this).apply {
            text = "Facebook Link Protection Setup"
            textSize = 14f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#EEF2F7"))
        })
        fbCard.addView(TextView(this).apply {
            text = "1. Tap \"Set as Default Link Guard\" above & select ReconForge Guard.\n" +
                "2. In Facebook App: Menu → Settings → Media → turn ON \"Links open externally\".\n" +
                "3. Or anytime, tap Share → \"Scan Link (ReconForge)\" without changing settings."
            textSize = 12f
            setLineSpacing(dp(3).toFloat(), 1f)
            setTextColor(Color.parseColor("#98A6B8"))
            setPadding(0, dp(6), 0, 0)
        })
        root.addView(fbCard, lpMarginBottom(14))

        // Recent checks card
        val histCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = cardBg()
            setPadding(dp(14), dp(14), dp(14), dp(14))
        }
        val histHeader = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        histHeader.addView(TextView(this).apply {
            text = "Recent Domains (max 15)"
            textSize = 14f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#EEF2F7"))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        })
        histHeader.addView(TextView(this).apply {
            text = "Clear"
            textSize = 12f
            setTextColor(Color.parseColor("#38BDF8"))
            setPadding(dp(8), dp(4), dp(4), dp(4))
            setOnClickListener {
                store.clearData()
                refreshStatsAndHistory()
                Toast.makeText(this@MainActivity, "Cache & history cleared.", Toast.LENGTH_SHORT).show()
            }
        })
        histCard.addView(histHeader)
        historyContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(8), 0, 0)
        }
        histCard.addView(historyContainer)
        root.addView(histCard, lpMarginBottom(14))

        // Web dashboard shortcut
        val webBtn = Button(this).apply {
            text = "OPEN RECONFORGE WEB SCANNER"
            textSize = 12f
            setTextColor(Color.parseColor("#CBD5E1"))
            background = cardBg("#0E141D", "#2D3D54")
            setOnClickListener {
                BrowserLauncher.openExternally(this@MainActivity, "https://reconforge-beta.vercel.app")
            }
        }
        root.addView(webBtn, lpMarginTop(2, height = dp(42)))

        return scroll
    }

    private fun refreshStatsAndHistory() {
        val kb = String.format("%.1f", store.estimateStorageBytes() / 1024.0)
        storageLabel.text = "0 background services · 0% idle battery · Cache: $kb KB / 32 KB max"

        historyContainer.removeAllViews()
        val entries = store.getHistory()
        if (entries.isEmpty()) {
            historyContainer.addView(TextView(this).apply {
                text = "No links checked yet. Share or tap a link to protect yourself."
                textSize = 12f
                setTextColor(Color.parseColor("#66758A"))
            })
            return
        }
        for (entry in entries) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(0, dp(5), 0, dp(5))
            }
            val color = when (entry.verdict) {
                Verdict.DANGER -> "#EF4444"
                Verdict.CAUTION -> "#F59E0B"
                Verdict.SAFE -> "#22C55E"
            }
            row.addView(TextView(this).apply {
                text = entry.domain
                textSize = 12f
                setTextColor(Color.parseColor("#DCE4EE"))
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            })
            row.addView(TextView(this).apply {
                text = entry.verdict.name
                textSize = 10f
                setTypeface(null, Typeface.BOLD)
                setTextColor(Color.parseColor(color))
                setPadding(dp(8), dp(2), dp(8), dp(2))
            })
            historyContainer.addView(row)
        }
    }

    private fun lpMarginBottom(bottomDp: Int): LinearLayout.LayoutParams =
        LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { bottomMargin = dp(bottomDp) }

    private fun lpMarginTop(topDp: Int, height: Int = LinearLayout.LayoutParams.WRAP_CONTENT): LinearLayout.LayoutParams =
        LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, height).apply {
            topMargin = dp(topDp)
        }
}
