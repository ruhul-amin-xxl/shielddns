package com.ruhulamin.shielddns

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.net.VpnService
import android.os.Bundle
import android.view.Gravity
import android.widget.*
import org.json.JSONObject
import java.net.URL
import kotlin.concurrent.thread

class MainActivity : Activity() {
    private lateinit var status: TextView
    private lateinit var stats: TextView
    private lateinit var dnsInput: EditText
    private lateinit var toggle: Button

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val prefs = getSharedPreferences("shielddns", MODE_PRIVATE)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; gravity = Gravity.CENTER_HORIZONTAL
            setPadding(64, 96, 64, 64); setBackgroundColor(Color.parseColor("#0B1220"))
        }
        fun text(s: String, size: Float, color: String = "#E6EDF3") = TextView(this).apply {
            text = s; textSize = size; setTextColor(Color.parseColor(color)); gravity = Gravity.CENTER
        }
        root.addView(text("🛡 ShieldDNS", 34f))
        root.addView(text("Block ads on your whole phone.\nOne tap. No root.", 15f, "#8B98A9"))
        status = text("Protection OFF", 20f, "#F85149"); status.setPadding(0, 64, 0, 16); root.addView(status)
        toggle = Button(this).apply { text = "START PROTECTION"; textSize = 18f }
        toggle.setOnClickListener { if (ShieldVpnService.running) stopShield() else startShield() }
        root.addView(toggle)
        root.addView(text("\nDNS server (leave default for AdGuard ad-block,\nor enter your ShieldDNS PC IP):", 13f, "#8B98A9"))
        dnsInput = EditText(this).apply {
            setText(prefs.getString("dns", ShieldVpnService.DEFAULT_DNS))
            setTextColor(Color.WHITE); gravity = Gravity.CENTER
        }
        root.addView(dnsInput)
        stats = text("", 14f, "#8B98A9"); stats.setPadding(0, 48, 0, 0); root.addView(stats)
        val updateBtn = Button(this).apply { text = "CHECK FOR UPDATES" }
        updateBtn.setOnClickListener { checkUpdate(manual = true) }
        root.addView(updateBtn)
        root.addView(text("\nRules auto-update every 12 hours.\nNote: DNS cannot block YouTube/Facebook in-app ads.", 12f, "#5B6B7F"))
        setContentView(root)
        refresh(); refreshRules(); checkUpdate(manual = false)
    }

    override fun onResume() { super.onResume(); refresh() }

    private fun refresh() {
        val on = ShieldVpnService.running
        status.text = if (on) "🛡 Protection ON" else "Protection OFF"
        status.setTextColor(Color.parseColor(if (on) "#3FB950" else "#F85149"))
        toggle.text = if (on) "STOP" else "START PROTECTION"
    }

    private fun startShield() {
        val dns = dnsInput.text.toString().trim().ifEmpty { ShieldVpnService.DEFAULT_DNS }
        getSharedPreferences("shielddns", MODE_PRIVATE).edit().putString("dns", dns).apply()
        val consent = VpnService.prepare(this)
        if (consent != null) startActivityForResult(consent, 1) else launchVpn(dns)
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 1 && resultCode == RESULT_OK)
            launchVpn(dnsInput.text.toString().trim().ifEmpty { ShieldVpnService.DEFAULT_DNS })
    }

    private fun launchVpn(dns: String) {
        startService(Intent(this, ShieldVpnService::class.java).putExtra(ShieldVpnService.EXTRA_DNS, dns))
        Thread.sleep(400); refresh()
        Toast.makeText(this, "ShieldDNS on — ads blocked via $dns", Toast.LENGTH_LONG).show()
    }

    private fun stopShield() {
        startService(Intent(this, ShieldVpnService::class.java).setAction(ShieldVpnService.ACTION_STOP))
        Thread.sleep(300); refresh()
    }

    /** Count rules in the same feeds the desktop app uses; cached 12h. */
    private fun refreshRules() {
        val prefs = getSharedPreferences("shielddns", MODE_PRIVATE)
        val cached = prefs.getLong("rulesAt", 0); val count = prefs.getInt("rules", 0)
        if (count > 0) stats.text = "Block rules loaded: %,d".format(count)
        if (System.currentTimeMillis() - cached < 12 * 3600_000L && count > 0) return
        thread {
            try {
                var total = 0
                for (url in listOf(
                    "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
                    "https://filters.adtidy.org/extension/chromium/filters/1.txt")) {
                    URL(url).openStream().bufferedReader().useLines { lines ->
                        total += lines.count { it.isNotBlank() && !it.startsWith("#") && !it.startsWith("!") }
                    }
                }
                prefs.edit().putInt("rules", total).putLong("rulesAt", System.currentTimeMillis()).apply()
                runOnUiThread { stats.text = "Block rules loaded: %,d (auto-updates every 12h)".format(total) }
            } catch (_: Exception) { /* offline: keep cached */ }
        }
    }

    /** Auto-update: check GitHub Releases, offer the new APK. */
    private fun checkUpdate(manual: Boolean) {
        thread {
            try {
                val json = JSONObject(URL(
                    "https://api.github.com/repos/ruhul-amin-xxl/shielddns/releases/latest")
                    .readText())
                val tag = json.getString("tag_name").removePrefix("v")
                val newer = tag.split(".").map { it.toIntOrNull() ?: 0 }
                    .zip(listOf(2, 0, 0)).any { (a, b) -> a > b }
                runOnUiThread {
                    if (newer) {
                        val apk = json.getJSONArray("assets").let { arr ->
                            (0 until arr.length()).map { arr.getJSONObject(it) }
                                .firstOrNull { it.getString("name").endsWith(".apk") }
                                ?.getString("browser_download_url")
                        } ?: json.getString("html_url")
                        Toast.makeText(this, "Update v$tag available — opening download…", Toast.LENGTH_LONG).show()
                        startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(apk)))
                    } else if (manual) Toast.makeText(this, "You are on the latest version", Toast.LENGTH_SHORT).show()
                }
            } catch (_: Exception) {
                if (manual) runOnUiThread {
                    Toast.makeText(this, "Update check failed (offline?)", Toast.LENGTH_SHORT).show() }
            }
        }
    }
}
