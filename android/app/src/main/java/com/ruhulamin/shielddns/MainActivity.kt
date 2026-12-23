package com.ruhulamin.shielddns

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.View
import android.view.ViewGroup
import android.webkit.JavascriptInterface
import android.webkit.WebChromeClient
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import android.widget.Toast
import org.json.JSONObject
import java.net.URL
import kotlin.concurrent.thread

/**
 * Unified ShieldDNS v3.0.0 Android Activity:
 * - Renders the unified 7-theme animated UI (assets/ui.html) inside a hardware-accelerated WebView,
 *   bridged synchronously in-process to ShieldDnsEngine and ShieldVpnService via ShieldNativeBridge.
 * - Manages VpnService.prepare() consent, Android 13+ notification permission, foreground VPN lifecycle,
 *   system bar theme color synchronization, back navigation, and GitHub Releases update checking.
 */
class MainActivity : Activity(), AndroidVpnController {

    private lateinit var webView: WebView

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ShieldDnsEngine.init(applicationContext)

        val currentTheme = ShieldCatalog.themeById(ShieldDnsEngine.state.value.themeId)
        applySystemBarColors(currentTheme.bgHex, currentTheme.isDark)

        val container = FrameLayout(this).apply {
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
            setBackgroundColor(currentTheme.bgArgb)
        }

        webView = WebView(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
            setBackgroundColor(currentTheme.bgArgb)
            settings.apply {
                javaScriptEnabled = true
                domStorageEnabled = true
                databaseEnabled = false
                allowFileAccess = true
                allowContentAccess = false
                cacheMode = WebSettings.LOAD_NO_CACHE
                mediaPlaybackRequiresUserGesture = true
                setSupportZoom(false)
                builtInZoomControls = false
                displayZoomControls = false
            }
            webViewClient = object : WebViewClient() {
                override fun onPageFinished(view: WebView?, url: String?) {
                    super.onPageFinished(view, url)
                    pushUiRefresh()
                }
            }
            webChromeClient = WebChromeClient()
            addJavascriptInterface(JsBridge(), "ShieldNativeBridge")
            loadUrl("file:///android_asset/ui.html")
        }

        container.addView(webView)
        setContentView(container)

        // Background rule refresh & silent release check on launch
        ShieldDnsEngine.refreshAllBlocklists()
        checkUpdate(manual = false)
    }

    override fun onResume() {
        super.onResume()
        ShieldDnsEngine.syncVpnRunning(ShieldVpnService.running)
        pushUiRefresh()
    }

    override fun onDestroy() {
        try {
            webView.removeJavascriptInterface("ShieldNativeBridge")
            webView.destroy()
        } catch (_: Exception) {}
        super.onDestroy()
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        if (::webView.isInitialized) {
            webView.evaluateJavascript("Boolean(window.__shieldHandleBack && window.__shieldHandleBack())") { res ->
                if (res != "true") {
                    @Suppress("DEPRECATION")
                    super.onBackPressed()
                }
            }
        } else {
            @Suppress("DEPRECATION")
            super.onBackPressed()
        }
    }

    override fun requestStartVpn() {
        runOnUiThread {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                    requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQ_NOTIF_PERMISSION)
                }
            }
            val consentIntent = VpnService.prepare(this)
            if (consentIntent != null) {
                @Suppress("DEPRECATION")
                startActivityForResult(consentIntent, REQ_VPN_CONSENT)
            } else {
                launchVpnService()
            }
        }
    }

    override fun requestStopVpn() {
        runOnUiThread {
            try {
                startService(Intent(this, ShieldVpnService::class.java).setAction(ShieldVpnService.ACTION_STOP))
            } catch (_: Exception) {}
            ShieldDnsEngine.syncVpnRunning(false)
            pushUiRefreshDelayed(250L)
        }
    }

    override fun requestUpdateCheck(): String {
        checkUpdate(manual = true)
        return "Checking GitHub Releases for ShieldDNS updates..."
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN_CONSENT && resultCode == RESULT_OK) {
            launchVpnService()
        } else if (requestCode == REQ_VPN_CONSENT) {
            Toast.makeText(this, "VPN permission is required to filter DNS locally.", Toast.LENGTH_SHORT).show()
            pushUiRefresh()
        }
    }

    private fun launchVpnService() {
        val svcIntent = Intent(this, ShieldVpnService::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(svcIntent)
        } else {
            startService(svcIntent)
        }
        ShieldDnsEngine.syncVpnRunning(true)
        pushUiRefreshDelayed(300L)
    }

    private fun pushUiRefresh() {
        if (!::webView.isInitialized) return
        runOnUiThread {
            webView.evaluateJavascript("window.__shieldRefreshNow && window.__shieldRefreshNow();", null)
        }
    }

    private fun pushUiRefreshDelayed(delayMs: Long) {
        if (!::webView.isInitialized) return
        webView.postDelayed({ pushUiRefresh() }, delayMs)
    }

    private fun applySystemBarColors(bgHex: String, isDark: Boolean) {
        try {
            val color = Color.parseColor(bgHex)
            window.statusBarColor = color
            window.navigationBarColor = color
            @Suppress("DEPRECATION")
            var flags = window.decorView.systemUiVisibility
            flags = if (!isDark) {
                flags or View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
            } else {
                flags and View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR.inv()
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                flags = if (!isDark) {
                    flags or View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR
                } else {
                    flags and View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR.inv()
                }
            }
            @Suppress("DEPRECATION")
            window.decorView.systemUiVisibility = flags
        } catch (_: Exception) {}
    }

    private fun checkUpdate(manual: Boolean) {
        thread {
            try {
                val json = JSONObject(
                    URL("https://api.github.com/repos/ruhul-amin-xxl/shielddns/releases/latest").readText()
                )
                val tag = json.getString("tag_name").removePrefix("v")
                val remoteParts = tag.split(".").map { it.toIntOrNull() ?: 0 }
                val currentParts = listOf(3, 0, 0)
                var newer = false
                for (i in 0 until 3) {
                    val r = remoteParts.getOrElse(i) { 0 }
                    val c = currentParts[i]
                    if (r != c) {
                        newer = r > c
                        break
                    }
                }
                runOnUiThread {
                    if (newer) {
                        val apkUrl = json.optJSONArray("assets")?.let { arr ->
                            (0 until arr.length()).map { arr.getJSONObject(it) }
                                .firstOrNull { it.optString("name").endsWith(".apk") }
                                ?.optString("browser_download_url")
                        }?.takeIf { it.isNotBlank() } ?: json.optString("html_url")
                        Toast.makeText(this, "ShieldDNS v$tag available — opening download…", Toast.LENGTH_LONG).show()
                        if (apkUrl.isNotBlank()) {
                            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(apkUrl)))
                        }
                    } else if (manual) {
                        Toast.makeText(this, "ShieldDNS v3.0.0 is up to date", Toast.LENGTH_SHORT).show()
                    }
                }
            } catch (_: Exception) {
                if (manual) {
                    runOnUiThread {
                        Toast.makeText(this, "Update check unavailable (offline)", Toast.LENGTH_SHORT).show()
                    }
                }
            }
        }
    }

    inner class JsBridge {
        @JavascriptInterface
        fun request(method: String?, pathAndQuery: String?, bodyJson: String?): String {
            return AndroidApiBridge.handleRequest(
                methodRaw = method ?: "GET",
                pathAndQuery = pathAndQuery ?: "/api/overview",
                bodyJson = bodyJson ?: "",
                vpnController = this@MainActivity
            )
        }

        @JavascriptInterface
        fun onThemeChanged(themeId: String?, bgHex: String?, isDark: Boolean) {
            if (!themeId.isNullOrBlank()) {
                ShieldDnsEngine.setTheme(themeId)
            }
            if (!bgHex.isNullOrBlank()) {
                runOnUiThread {
                    applySystemBarColors(bgHex, isDark)
                }
            }
        }
    }

    companion object {
        private const val REQ_VPN_CONSENT = 3001
        private const val REQ_NOTIF_PERMISSION = 3002
    }
}
