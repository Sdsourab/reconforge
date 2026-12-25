package com.reconforge.safeguard

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.widget.Toast

/**
 * Opens verified URLs in a real external browser while explicitly excluding
 * ReconForge Safeguard itself to prevent infinite intercept loops.
 */
object BrowserLauncher {

    private val PREFERRED_BROWSERS = listOf(
        "com.android.chrome",
        "com.brave.browser",
        "org.mozilla.firefox",
        "com.sec.android.app.sbrowser",
        "com.microsoft.emmx",
        "com.opera.browser",
        "com.opera.mini.native"
    )

    fun openExternally(context: Context, url: String) {
        val safeUri = try {
            val parsed = Uri.parse(url)
            val scheme = parsed.scheme?.lowercase()
            if (scheme != "http" && scheme != "https") return
            parsed
        } catch (_: Exception) {
            return
        }

        val viewIntent = Intent(Intent.ACTION_VIEW, safeUri).apply {
            addCategory(Intent.CATEGORY_BROWSABLE)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }

        val pm = context.packageManager
        val resolved = pm.queryIntentActivities(viewIntent, PackageManager.MATCH_ALL)
            .map { it.activityInfo }
            .filter { it.packageName != context.packageName && it.exported }

        if (resolved.isEmpty()) {
            Toast.makeText(context, "No external browser found.", Toast.LENGTH_SHORT).show()
            return
        }

        val preferred = PREFERRED_BROWSERS.firstNotNullOfOrNull { pkg ->
            resolved.firstOrNull { it.packageName == pkg }
        }

        if (preferred != null) {
            viewIntent.setPackage(preferred.packageName)
            context.startActivity(viewIntent)
            return
        }

        val targets = resolved.map { info ->
            Intent(Intent.ACTION_VIEW, safeUri).apply {
                addCategory(Intent.CATEGORY_BROWSABLE)
                setClassName(info.packageName, info.name)
            }
        }
        val chooser = Intent.createChooser(targets.first(), "Open link with").apply {
            if (targets.size > 1) {
                putExtra(Intent.EXTRA_INITIAL_INTENTS, targets.drop(1).toTypedArray())
            }
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(chooser)
    }
}
