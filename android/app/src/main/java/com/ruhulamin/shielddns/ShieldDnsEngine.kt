package com.ruhulamin.shielddns

import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.ApplicationInfo
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.LinkedHashMap
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.max
import kotlin.math.roundToInt

sealed class EvalDecision {
    data class Allow(val reason: String) : EvalDecision()
    data class Block(val reason: String, val forceNxDomain: Boolean = false) : EvalDecision()
    data class RewriteCname(val target: String, val reason: String) : EvalDecision()
}

data class ProbeResultItem(
    val endpoint: String,
    val latencyMs: Double,
    val reachable: Boolean,
    val error: String = ""
)

private data class CachedDnsEntry(
    val wire: ByteArray,
    val expiresAtMs: Long
)

/**
 * Core Android DNS filtering, RFC-1035 packet engine, LRU cache, DoH/UDP upstream resolver,
 * latency benchmarker, and persistent state manager powering ShieldVpnService and the unified UI.
 */
object ShieldDnsEngine {
    private const val PREFS_NAME = "shielddns_v30"
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val logIdGen = AtomicLong(1L)
    private val startedAtMs: Long = System.currentTimeMillis()

    @Volatile
    private var appContext: Context? = null

    @Volatile
    private var prefs: SharedPreferences? = null

    @Volatile
    var socketProtector: ((DatagramSocket) -> Boolean)? = null

    @Volatile
    var upstreamOverrideForTests: ((ByteArray) -> ByteArray?)? = null

    private val remoteDownloadedDomains = ConcurrentHashMap<String, Boolean>()
    private val cacheLock = Any()
    private val dnsCache = object : LinkedHashMap<String, CachedDnsEntry>(512, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, CachedDnsEntry>?): Boolean {
            return size > maxCacheEntries(_state.value.settings.cacheSize)
        }
    }

    private val _state = MutableStateFlow(createInitialState())
    val state: StateFlow<DashboardState> = _state.asStateFlow()

    @Volatile
    var logFeedPaused: Boolean = false
    private val bufferedLogs = mutableListOf<QueryLogEntry>()

    init {
        scope.launch {
            while (true) {
                delay(1000L)
                tickPauseTimer()
            }
        }
    }

    fun normalizeBlockMode(raw: String): String = when (raw.trim().lowercase()) {
        "nxdomain" -> "nxdomain"
        "refused" -> "refused"
        "block-page", "block_page" -> "block-page"
        else -> "null-ip"
    }

    fun createInitialState(): DashboardState {
        val fmt = SimpleDateFormat("HH:mm", Locale.US)
        val now = System.currentTimeMillis()
        val points = (23 downTo 0).map { i ->
            TimePoint(
                label = fmt.format(Date(now - i * 60_000L)),
                allowed = 0,
                blocked = 0
            )
        }
        return DashboardState(
            themeId = "midnight",
            vpnRunning = ShieldVpnService.running,
            timeline = points,
            blocklists = ShieldCatalog.defaultBlocklists(),
            services = ShieldCatalog.defaultServices(),
            blockRules = listOf(
                CustomRuleItem("telemetry.ad-sdk.net", "Default"),
                CustomRuleItem("*.popundernetwork.org", "Default")
            ),
            allowRules = listOf(
                CustomRuleItem("s.youtube.com", "Default")
            ),
            devices = ShieldCatalog.defaultDevices(),
            apps = ShieldCatalog.defaultApps(),
            upstream = UpstreamStateConfig(),
            safeSearch = SafeSearchConfig(),
            settings = EngineSettingsConfig()
        )
    }

    fun init(context: Context) {
        val app = context.applicationContext
        if (appContext != null) {
            syncVpnRunning(ShieldVpnService.running)
            return
        }
        appContext = app
        val sp = app.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs = sp
        loadFromPrefs(sp, app)
    }

    fun resetForTests() {
        synchronized(cacheLock) { dnsCache.clear() }
        remoteDownloadedDomains.clear()
        synchronized(bufferedLogs) { bufferedLogs.clear() }
        logFeedPaused = false
        upstreamOverrideForTests = null
        _state.value = createInitialState()
    }

    fun uptimeSeconds(): Long = max(1L, (System.currentTimeMillis() - startedAtMs) / 1000L)

    fun cacheEntryCount(): Int = synchronized(cacheLock) { dnsCache.size }

    private fun loadFromPrefs(sp: SharedPreferences, context: Context) {
        val legacyPrefs = context.getSharedPreferences("shielddns", Context.MODE_PRIVATE)
        val legacyDns = legacyPrefs.getString("dns", null)

        val snapshotJson = sp.getString("engine_state_v3_json", null)
        if (!snapshotJson.isNullOrBlank()) {
            importPersistedStateJson(snapshotJson)
            val savedBypassed = _state.value.apps.filter { it.bypass }.map { it.pkg }.toSet()
            val merged = mergeInstalledApps(context, _state.value.apps, savedBypassed)
            _state.update { it.copy(vpnRunning = ShieldVpnService.running, apps = merged) }
            return
        }

        // First run or migration from v2 legacy prefs
        if (!legacyDns.isNullOrBlank() && legacyDns != ShieldVpnService.DEFAULT_DNS) {
            if (legacyDns.startsWith("https://")) {
                setCustomDohUpstream(legacyDns)
            } else {
                setCustomUdpUpstream(legacyDns, 53)
            }
        }
        val mergedApps = mergeInstalledApps(context, ShieldCatalog.defaultApps(), null)
        _state.update { it.copy(vpnRunning = ShieldVpnService.running, apps = mergedApps) }
        persist()
    }

    /**
     * Serializes full engine state (theme, counters, persisted query log, topBlocked, devices,
     * blocklists, 38 services, custom rules, apps, upstream, SafeSearch, and engine settings) to JSON.
     */
    fun exportPersistedStateJson(): String {
        val st = _state.value
        val root = JSONObject()
        root.put("themeId", st.themeId)
        root.put("totalQueries", st.totalQueries)
        root.put("blockedQueries", st.blockedQueries)
        root.put("cachedQueries", st.cachedQueries)
        root.put("threatsDetected", st.threatsDetected)
        root.put("avgLatencyMs", st.avgLatencyMs)

        root.put("enabledLists", JSONArray(st.blocklists.filter { it.enabled }.map { it.id }))
        val customListsArr = JSONArray()
        st.blocklists.filter { it.custom }.forEach { b ->
            customListsArr.put(JSONObject().apply {
                put("id", b.id)
                put("name", b.name)
                put("category", b.category)
                put("url", b.url)
                put("domains", b.domains)
                put("enabled", b.enabled)
            })
        }
        root.put("customLists", customListsArr)

        root.put("blockedServices", JSONArray(st.services.filter { it.blocked }.map { it.id }))
        root.put("blockRules", JSONArray(st.blockRules.map { it.domain }))
        root.put("allowRules", JSONArray(st.allowRules.map { it.domain }))

        val topObj = JSONObject()
        st.topBlocked.forEach { (k, v) -> topObj.put(k, v) }
        root.put("topBlocked", topObj)

        val logsArr = JSONArray()
        st.logs.take(150).forEach { l ->
            logsArr.put(JSONObject().apply {
                put("id", l.id)
                put("time", l.time)
                put("timestampIso", l.timestampIso)
                put("domain", l.domain)
                put("device", l.device)
                put("deviceIp", l.deviceIp)
                put("qtype", l.qtype)
                put("status", l.status)
                put("reason", l.reason)
                put("rcode", l.rcode)
                put("answers", JSONArray(l.answers))
                put("latencyMs", l.latencyMs)
            })
        }
        root.put("logs", logsArr)

        val devsArr = JSONArray()
        st.devices.forEach { d ->
            devsArr.put(JSONObject().apply {
                put("id", d.id)
                put("name", d.name)
                put("ip", d.ip)
                put("mac", d.mac)
                put("type", d.type)
                put("online", d.online)
                put("queriesToday", d.queriesToday)
                put("blockedToday", d.blockedToday)
                put("profile", d.profile)
                put("dailyLimit", d.dailyLimit)
                put("bedtimeEnabled", d.bedtimeEnabled)
                put("bedtimeStart", d.bedtimeStart)
                put("bedtimeEnd", d.bedtimeEnd)
            })
        }
        root.put("devices", devsArr)

        val appsArr = JSONArray()
        st.apps.forEach { a ->
            appsArr.put(JSONObject().apply {
                put("id", a.id)
                put("name", a.name)
                put("pkg", a.pkg)
                put("category", a.category)
                put("bypass", a.bypass)
                put("custom", a.custom)
                put("note", a.note)
            })
        }
        root.put("apps", appsArr)

        root.put("upstream", JSONObject().apply {
            put("protocol", st.upstream.protocol)
            put("selectedId", st.upstream.selectedId)
            put("customDohUrl", st.upstream.customDohUrl)
            put("customUdpIp", st.upstream.customUdpIp)
            put("customUdpPort", st.upstream.customUdpPort)
            put("fallbackEnabled", st.upstream.fallbackEnabled)
            put("fallbackServer", st.upstream.fallbackServer)
            put("fallbackTimeoutMs", st.upstream.fallbackTimeoutMs)
        })

        root.put("safeSearch", JSONObject().apply {
            put("master", st.safeSearch.master)
            put("google", st.safeSearch.google)
            put("bing", st.safeSearch.bing)
            put("duckduckgo", st.safeSearch.duckduckgo)
            put("youtube", st.safeSearch.youtube)
            put("youtubeLevel", st.safeSearch.youtubeLevel)
        })

        root.put("settings", JSONObject().apply {
            put("dnssec", st.settings.dnssec)
            put("ecs", st.settings.ecs)
            put("cnameUncloaking", st.settings.cnameUncloaking)
            put("rebindingGuard", st.settings.rebindingGuard)
            put("cacheEnabled", st.settings.cacheEnabled)
            put("cacheSize", st.settings.cacheSize)
            put("queryLogging", st.settings.queryLogging)
            put("logRetention", st.settings.logRetention)
            put("ipv6Enabled", st.settings.ipv6Enabled)
            put("blockStyle", normalizeBlockMode(st.settings.blockStyle))
        })

        return root.toString()
    }

    fun importPersistedStateJson(raw: String) {
        val root = try { JSONObject(raw) } catch (_: Exception) { return }
        val theme = ShieldCatalog.themeById(root.optString("themeId", "midnight")).id
        val total = root.optLong("totalQueries", 0L)
        val blocked = root.optLong("blockedQueries", 0L)
        val cached = root.optLong("cachedQueries", 0L)
        val threats = root.optLong("threatsDetected", 0L)
        val avgLat = root.optDouble("avgLatencyMs", 0.0).let { if (it.isNaN()) 0.0 else it }

        val enabledListIds = root.optJSONArray("enabledLists")?.let { arr ->
            (0 until arr.length()).map { arr.optString(it) }.toSet()
        }
        val baseLists = ShieldCatalog.defaultBlocklists().map { b ->
            if (enabledListIds != null) b.copy(enabled = enabledListIds.contains(b.id)) else b
        }.toMutableList()
        root.optJSONArray("customLists")?.let { arr ->
            for (i in arr.length() - 1 downTo 0) {
                val o = arr.optJSONObject(i) ?: continue
                baseLists.add(
                    0,
                    BlocklistItem(
                        id = o.optString("id", "bl-custom-$i"),
                        name = o.optString("name", "Custom List"),
                        category = o.optString("category", "Custom"),
                        desc = "Custom external domain blocklist subscription.",
                        url = o.optString("url", ""),
                        domains = o.optInt("domains", 18500),
                        updated = "Subscribed",
                        enabled = o.optBoolean("enabled", true),
                        custom = true
                    )
                )
            }
        }

        val blockedSvcSet = root.optJSONArray("blockedServices")?.let { arr ->
            (0 until arr.length()).map { arr.optString(it) }.toSet()
        }
        val services = ShieldCatalog.defaultServices().map { s ->
            if (blockedSvcSet != null) s.copy(blocked = blockedSvcSet.contains(s.id)) else s
        }

        val blockRules = root.optJSONArray("blockRules")?.let { arr ->
            (0 until arr.length()).mapNotNull { arr.optString(it).takeIf { d -> d.isNotBlank() } }.map { CustomRuleItem(it, "Saved") }
        } ?: _state.value.blockRules

        val allowRules = root.optJSONArray("allowRules")?.let { arr ->
            (0 until arr.length()).mapNotNull { arr.optString(it).takeIf { d -> d.isNotBlank() } }.map { CustomRuleItem(it, "Saved") }
        } ?: _state.value.allowRules

        val topBlocked = mutableMapOf<String, Int>()
        root.optJSONObject("topBlocked")?.let { obj ->
            val keys = obj.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                topBlocked[k] = obj.optInt(k, 0)
            }
        }

        val logs = mutableListOf<QueryLogEntry>()
        root.optJSONArray("logs")?.let { arr ->
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val ansArr = o.optJSONArray("answers")
                val ans = if (ansArr != null) (0 until ansArr.length()).map { ansArr.optString(it) } else emptyList()
                logs.add(
                    QueryLogEntry(
                        id = o.optLong("id", (i + 1).toLong()),
                        time = o.optString("time", ""),
                        timestampIso = o.optString("timestampIso", ""),
                        domain = o.optString("domain", ""),
                        device = o.optString("device", "This Android Device"),
                        deviceIp = o.optString("deviceIp", "10.111.222.1"),
                        qtype = o.optString("qtype", "A"),
                        status = o.optString("status", "allowed"),
                        reason = o.optString("reason", ""),
                        rcode = o.optString("rcode", "NOERROR"),
                        answers = ans,
                        latencyMs = o.optDouble("latencyMs", 0.0)
                    )
                )
            }
        }
        if (logs.isNotEmpty()) {
            logIdGen.set((logs.maxOfOrNull { it.id } ?: 0L) + 1L)
        }

        val devices = root.optJSONArray("devices")?.let { arr ->
            val list = mutableListOf<DevicePolicyItem>()
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                list.add(
                    DevicePolicyItem(
                        id = o.optString("id", "dev-$i"),
                        name = o.optString("name", "Device"),
                        ip = o.optString("ip", "10.111.222.1"),
                        mac = o.optString("mac", "VPN-TUN0"),
                        type = o.optString("type", "phone"),
                        online = o.optBoolean("online", true),
                        queriesToday = o.optInt("queriesToday", 0),
                        blockedToday = o.optInt("blockedToday", 0),
                        profile = o.optString("profile", "Standard"),
                        dailyLimit = o.optInt("dailyLimit", 0),
                        bedtimeEnabled = o.optBoolean("bedtimeEnabled", false),
                        bedtimeStart = o.optString("bedtimeStart", "22:30"),
                        bedtimeEnd = o.optString("bedtimeEnd", "07:00")
                    )
                )
            }
            list.ifEmpty { ShieldCatalog.defaultDevices() }
        } ?: ShieldCatalog.defaultDevices()

        val apps = root.optJSONArray("apps")?.let { arr ->
            val list = mutableListOf<AppBypassItem>()
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                list.add(
                    AppBypassItem(
                        id = o.optString("id", "app-$i"),
                        name = o.optString("name", "App"),
                        pkg = o.optString("pkg", ""),
                        category = o.optString("category", "System"),
                        bypass = o.optBoolean("bypass", false),
                        custom = o.optBoolean("custom", false),
                        note = o.optString("note", "Configured split-tunnel app policy")
                    )
                )
            }
            list.ifEmpty { ShieldCatalog.defaultApps() }
        } ?: ShieldCatalog.defaultApps()

        val upObj = root.optJSONObject("upstream")
        val ssObj = root.optJSONObject("safeSearch")
        val setObj = root.optJSONObject("settings")

        _state.update { cur ->
            cur.copy(
                themeId = theme,
                totalQueries = total,
                blockedQueries = blocked,
                allowedQueries = max(0L, total - blocked),
                cachedQueries = cached,
                threatsDetected = threats,
                avgLatencyMs = avgLat,
                blocklists = baseLists,
                services = services,
                blockRules = blockRules,
                allowRules = allowRules,
                topBlocked = topBlocked,
                logs = logs,
                devices = devices,
                apps = apps,
                upstream = if (upObj != null) cur.upstream.copy(
                    protocol = upObj.optString("protocol", "doh"),
                    selectedId = upObj.optString("selectedId", "cloudflare-doh"),
                    customDohUrl = upObj.optString("customDohUrl", ""),
                    customUdpIp = upObj.optString("customUdpIp", ""),
                    customUdpPort = upObj.optInt("customUdpPort", 53),
                    fallbackEnabled = upObj.optBoolean("fallbackEnabled", true),
                    fallbackServer = upObj.optString("fallbackServer", "udp://9.9.9.9:53"),
                    fallbackTimeoutMs = upObj.optInt("fallbackTimeoutMs", 2500)
                ) else cur.upstream,
                safeSearch = if (ssObj != null) SafeSearchConfig(
                    master = ssObj.optBoolean("master", true),
                    google = ssObj.optBoolean("google", true),
                    bing = ssObj.optBoolean("bing", true),
                    duckduckgo = ssObj.optBoolean("duckduckgo", true),
                    youtube = ssObj.optBoolean("youtube", false),
                    youtubeLevel = ssObj.optString("youtubeLevel", "Strict")
                ) else cur.safeSearch,
                settings = if (setObj != null) EngineSettingsConfig(
                    dnssec = setObj.optBoolean("dnssec", true),
                    ecs = setObj.optBoolean("ecs", false),
                    cnameUncloaking = setObj.optBoolean("cnameUncloaking", true),
                    rebindingGuard = setObj.optBoolean("rebindingGuard", true),
                    cacheEnabled = setObj.optBoolean("cacheEnabled", true),
                    cacheSize = setObj.optString("cacheSize", "128 MB"),
                    queryLogging = setObj.optBoolean("queryLogging", true),
                    logRetention = setObj.optString("logRetention", "7d"),
                    ipv6Enabled = setObj.optBoolean("ipv6Enabled", true),
                    blockStyle = normalizeBlockMode(setObj.optString("blockStyle", "null-ip"))
                ) else cur.settings
            )
        }
    }

    private fun mergeInstalledApps(
        context: Context,
        existing: List<AppBypassItem>,
        savedBypassedPkgs: Set<String>?
    ): List<AppBypassItem> {
        val list = existing.map { a ->
            if (savedBypassedPkgs != null) a.copy(bypass = savedBypassedPkgs.contains(a.pkg)) else a
        }.toMutableList()
        val seen = list.map { it.pkg }.toMutableSet()
        try {
            val pm = context.packageManager
            val installed = pm.getInstalledApplications(0)
                .filter { (it.flags and ApplicationInfo.FLAG_SYSTEM) == 0 && it.packageName != context.packageName }
                .take(24)
            for (info in installed) {
                if (seen.add(info.packageName)) {
                    val label = pm.getApplicationLabel(info).toString().ifBlank { info.packageName }
                    list.add(
                        AppBypassItem(
                            id = "pkg-${info.packageName}",
                            name = label,
                            pkg = info.packageName,
                            category = "System",
                            bypass = savedBypassedPkgs?.contains(info.packageName) ?: false,
                            custom = false,
                            note = "Installed Android application"
                        )
                    )
                }
            }
        } catch (_: Exception) {}
        return list
    }

    fun persist() {
        val sp = prefs ?: return
        try {
            sp.edit().putString("engine_state_v3_json", exportPersistedStateJson()).apply()
        } catch (_: Exception) {}
    }

    private fun requestVpnReloadIfRunning() {
        val ctx = appContext ?: return
        if (ShieldVpnService.running) {
            try {
                ctx.startService(Intent(ctx, ShieldVpnService::class.java).setAction(ShieldVpnService.ACTION_RELOAD))
            } catch (_: Exception) {}
        }
    }

    fun syncVpnRunning(isRunning: Boolean) {
        _state.update { it.copy(vpnRunning = isRunning) }
    }

    /* ======================================================================
       UI & API ACTIONS WIRED TO REAL ENGINE STATE
       ====================================================================== */
    fun setTheme(themeId: String) {
        val valid = ShieldCatalog.themeById(themeId).id
        _state.update { it.copy(themeId = valid) }
        persist()
    }

    fun pauseProtection(minutes: Int) {
        if (minutes <= 0) {
            resumeProtection()
            return
        }
        val mins = minutes.coerceIn(1, 1440)
        val durMs = mins * 60_000L
        _state.update {
            it.copy(
                pauseActive = true,
                pauseDurationMs = durMs,
                pauseEndsAtMs = System.currentTimeMillis() + durMs
            )
        }
    }

    fun resumeProtection() {
        _state.update { it.copy(pauseActive = false, pauseEndsAtMs = 0L, pauseDurationMs = 0L) }
    }

    private fun tickPauseTimer() {
        val st = _state.value
        if (st.pauseActive && System.currentTimeMillis() >= st.pauseEndsAtMs) {
            resumeProtection()
        }
    }

    fun clearQueryLog() {
        synchronized(bufferedLogs) { bufferedLogs.clear() }
        _state.update { it.copy(logs = emptyList()) }
        persist()
    }

    fun resetStats() {
        val fmt = SimpleDateFormat("HH:mm", Locale.US)
        val now = System.currentTimeMillis()
        val points = (23 downTo 0).map { i ->
            TimePoint(fmt.format(Date(now - i * 60_000L)), 0, 0)
        }
        _state.update { cur ->
            cur.copy(
                totalQueries = 0L,
                blockedQueries = 0L,
                allowedQueries = 0L,
                cachedQueries = 0L,
                threatsDetected = 0L,
                avgLatencyMs = 0.0,
                topBlocked = emptyMap(),
                timeline = points,
                devices = cur.devices.map { it.copy(queriesToday = 0, blockedToday = 0) }
            )
        }
        persist()
    }

    fun toggleBlocklist(id: String) {
        _state.update { cur ->
            cur.copy(blocklists = cur.blocklists.map { if (it.id == id) it.copy(enabled = !it.enabled) else it })
        }
        flushCache()
        persist()
    }

    fun setBlocklistEnabled(id: String, enabled: Boolean) {
        _state.update { cur ->
            cur.copy(blocklists = cur.blocklists.map { if (it.id == id) it.copy(enabled = enabled) else it })
        }
        flushCache()
        persist()
    }

    fun addCustomBlocklist(nameInput: String, urlInput: String, category: String): Result<String> {
        val url = urlInput.trim()
        if (!url.startsWith("https://") && !url.startsWith("http://")) {
            return Result.failure(IllegalArgumentException("Enter a valid http:// or https:// blocklist URL."))
        }
        val st = _state.value
        if (st.blocklists.any { it.url.equals(url, ignoreCase = true) }) {
            return Result.failure(IllegalArgumentException("This blocklist URL is already subscribed."))
        }
        val host = try { URL(url).host } catch (_: Exception) { "custom" }
        val finalName = nameInput.trim().ifEmpty { "Custom Filter ($host)" }
        val newItem = BlocklistItem(
            id = "bl-custom-${System.currentTimeMillis()}",
            name = finalName,
            category = category.ifBlank { "Custom" },
            desc = "Custom external domain blocklist subscription.",
            url = url,
            domains = 18500,
            updated = "Just now",
            enabled = true,
            custom = true
        )
        _state.update { it.copy(blocklists = listOf(newItem) + it.blocklists) }
        persist()
        refreshAllBlocklists()
        return Result.success(finalName)
    }

    fun removeCustomBlocklist(id: String) {
        _state.update { cur -> cur.copy(blocklists = cur.blocklists.filterNot { it.id == id && it.custom }) }
        flushCache()
        persist()
    }

    fun refreshAllBlocklists(onDone: ((Int) -> Unit)? = null) {
        scope.launch {
            var loadedTotal = 0
            val updatedLists = _state.value.blocklists.map { item ->
                if (!item.enabled) return@map item
                try {
                    val conn = (URL(item.url).openConnection() as HttpURLConnection).apply {
                        connectTimeout = 5000
                        readTimeout = 7000
                        setRequestProperty("User-Agent", "ShieldDNS-Android/3.0")
                    }
                    var count = 0
                    conn.inputStream.bufferedReader().useLines { lines ->
                        lines.take(80_000).forEach { raw ->
                            val dom = extractDomainFromFilterLine(raw)
                            if (dom != null) {
                                remoteDownloadedDomains[dom] = true
                                count++
                            }
                        }
                    }
                    loadedTotal += count
                    item.copy(domains = if (count > 0) max(item.domains, count) else item.domains, updated = "Just now")
                } catch (_: Exception) {
                    loadedTotal += item.domains
                    item.copy(updated = "Cached")
                }
            }
            _state.update { it.copy(blocklists = updatedLists) }
            flushCache()
            persist()
            onDone?.invoke(loadedTotal)
        }
    }

    fun setServiceBlocked(id: String, blocked: Boolean) {
        _state.update { cur ->
            cur.copy(services = cur.services.map { if (it.id.equals(id, true)) it.copy(blocked = blocked) else it })
        }
        flushCache()
        persist()
    }

    fun setServicesBulk(ids: List<String>, blocked: Boolean) {
        val idSet = ids.map { it.lowercase() }.toSet()
        _state.update { cur ->
            cur.copy(services = cur.services.map { if (idSet.contains(it.id.lowercase())) it.copy(blocked = blocked) else it })
        }
        flushCache()
        persist()
    }

    fun toggleService(id: String) {
        _state.update { cur ->
            cur.copy(services = cur.services.map { if (it.id == id) it.copy(blocked = !it.blocked) else it })
        }
        flushCache()
        persist()
    }

    fun normalizeAndValidateRuleDomain(raw: String): String? {
        val clean = raw.trim().lowercase()
            .removePrefix("@@")
            .removePrefix("||")
            .removeSuffix("^")
            .removePrefix("https://").removePrefix("http://")
            .substringBefore('/').substringBefore(':')
        val regex = Regex("""^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$""")
        return if (clean.length <= 253 && regex.matches(clean)) clean else null
    }

    fun addCustomRule(isBlock: Boolean, rawDomain: String): Result<String> {
        val dom = normalizeAndValidateRuleDomain(rawDomain)
            ?: return Result.failure(IllegalArgumentException("Enter a valid domain (e.g. ads.example.com or *.tracker.net)."))
        _state.update { cur ->
            if (isBlock) {
                cur.copy(
                    blockRules = listOf(CustomRuleItem(dom, "Just now")) + cur.blockRules.filterNot { it.domain == dom },
                    allowRules = cur.allowRules.filterNot { it.domain == dom }
                )
            } else {
                cur.copy(
                    allowRules = listOf(CustomRuleItem(dom, "Just now")) + cur.allowRules.filterNot { it.domain == dom },
                    blockRules = cur.blockRules.filterNot { it.domain == dom }
                )
            }
        }
        flushCache()
        persist()
        return Result.success(dom)
    }

    fun removeCustomRule(isBlock: Boolean, rawDomain: String) {
        val clean = rawDomain.trim().lowercase()
            .removePrefix("@@").removePrefix("||").removeSuffix("^")
        _state.update { cur ->
            if (isBlock) cur.copy(blockRules = cur.blockRules.filterNot { it.domain == clean || it.domain.removePrefix("*.") == clean })
            else cur.copy(allowRules = cur.allowRules.filterNot { it.domain == clean || it.domain.removePrefix("*.") == clean })
        }
        flushCache()
        persist()
    }

    fun updateDevice(
        id: String,
        name: String? = null,
        online: Boolean? = null,
        profile: String? = null,
        dailyLimit: Int? = null,
        bedtimeEnabled: Boolean? = null,
        bedtimeStart: String? = null,
        bedtimeEnd: String? = null
    ) {
        _state.update { cur ->
            cur.copy(devices = cur.devices.map { d ->
                if (d.id != id) d else d.copy(
                    name = name?.trim()?.ifEmpty { d.name } ?: d.name,
                    online = online ?: d.online,
                    profile = profile ?: d.profile,
                    dailyLimit = dailyLimit?.coerceAtLeast(0) ?: d.dailyLimit,
                    bedtimeEnabled = bedtimeEnabled ?: d.bedtimeEnabled,
                    bedtimeStart = bedtimeStart ?: d.bedtimeStart,
                    bedtimeEnd = bedtimeEnd ?: d.bedtimeEnd
                )
            })
        }
        persist()
    }

    fun registerDevice(name: String, ip: String, mac: String, type: String, profile: String): Result<DevicePolicyItem> {
        val cleanName = name.trim()
        val cleanIp = ip.trim()
        if (cleanName.isEmpty()) return Result.failure(IllegalArgumentException("Enter a device name."))
        val ipParts = cleanIp.split(".")
        if (ipParts.size != 4 || ipParts.any { (it.toIntOrNull() ?: -1) !in 0..255 }) {
            return Result.failure(IllegalArgumentException("Enter a valid IPv4 address."))
        }
        if (_state.value.devices.any { it.ip == cleanIp }) {
            return Result.failure(IllegalArgumentException("A device with IP $cleanIp already exists."))
        }
        val item = DevicePolicyItem(
            id = "dev-${System.currentTimeMillis()}",
            name = cleanName,
            ip = cleanIp,
            mac = mac.trim().uppercase().ifEmpty { "AA:BB:CC:00:11:22" },
            type = type.ifBlank { "phone" },
            online = true,
            queriesToday = 0,
            blockedToday = 0,
            profile = profile.ifBlank { "Standard" },
            dailyLimit = 0,
            bedtimeEnabled = false,
            bedtimeStart = "22:30",
            bedtimeEnd = "07:00"
        )
        _state.update { it.copy(devices = listOf(item) + it.devices) }
        persist()
        return Result.success(item)
    }

    fun removeDevice(id: String) {
        if (id == "dev-local") return
        _state.update { cur -> cur.copy(devices = cur.devices.filterNot { it.id == id }) }
        persist()
    }

    fun setAppBypass(id: String, bypass: Boolean) {
        _state.update { cur ->
            cur.copy(apps = cur.apps.map { if (it.id == id) it.copy(bypass = bypass) else it })
        }
        persist()
        requestVpnReloadIfRunning()
    }

    fun toggleAppBypass(id: String) {
        _state.update { cur ->
            cur.copy(apps = cur.apps.map { if (it.id == id) it.copy(bypass = !it.bypass) else it })
        }
        persist()
        requestVpnReloadIfRunning()
    }

    fun addAppBypass(name: String, pkgInput: String, category: String): Result<AppBypassItem> {
        val cleanName = name.trim()
        if (cleanName.isEmpty()) return Result.failure(IllegalArgumentException("Enter an application name."))
        val pkg = pkgInput.trim().ifEmpty { "app.custom." + cleanName.lowercase().replace(Regex("[^a-z0-9]+"), "") }
        if (_state.value.apps.any { it.name.equals(cleanName, true) || it.pkg.equals(pkg, true) }) {
            return Result.failure(IllegalArgumentException("Application with this name or package already exists."))
        }
        val item = AppBypassItem(
            id = "app-${System.currentTimeMillis()}",
            name = cleanName,
            pkg = pkg,
            category = category.ifBlank { "System" },
            bypass = true,
            custom = true,
            note = "User-added VPN split-tunnel bypass (addDisallowedApplication)"
        )
        _state.update { it.copy(apps = listOf(item) + it.apps) }
        persist()
        requestVpnReloadIfRunning()
        return Result.success(item)
    }

    fun removeAppBypass(id: String) {
        _state.update { cur -> cur.copy(apps = cur.apps.filterNot { it.id == id }) }
        persist()
        requestVpnReloadIfRunning()
    }

    fun getBypassedPackages(): List<String> =
        _state.value.apps.filter { it.bypass }.map { it.pkg }

    fun setPrimaryUpstreamEndpoint(rawEndpoint: String): Result<Unit> {
        val ep = rawEndpoint.trim()
        if (ep.startsWith("https://")) {
            val preset = ShieldCatalog.DOH_PRESETS.firstOrNull { it.endpoint.equals(ep, true) }
            return if (preset != null) {
                _state.update { it.copy(upstream = it.upstream.copy(protocol = "doh", selectedId = preset.id)) }
                persist()
                Result.success(Unit)
            } else {
                setCustomDohUpstream(ep)
            }
        }
        val cleanUdp = ep.removePrefix("udp://")
        val host = cleanUdp.substringBefore(':').trim()
        val port = cleanUdp.substringAfter(':', "53").toIntOrNull() ?: 53
        val preset = ShieldCatalog.UDP_PRESETS.firstOrNull { it.endpoint == host && it.port == port }
        return if (preset != null) {
            _state.update { it.copy(upstream = it.upstream.copy(protocol = "udp", selectedId = preset.id)) }
            persist()
            Result.success(Unit)
        } else {
            setCustomUdpUpstream(host, port)
        }
    }

    fun setCustomDohUpstream(urlInput: String): Result<Unit> {
        val url = urlInput.trim()
        if (!url.startsWith("https://") || url.length < 12) {
            return Result.failure(IllegalArgumentException("Custom DoH URL must start with https://"))
        }
        _state.update { cur ->
            cur.copy(upstream = cur.upstream.copy(protocol = "doh", selectedId = "custom-doh", customDohUrl = url))
        }
        persist()
        return Result.success(Unit)
    }

    fun setCustomUdpUpstream(ipInput: String, port: Int): Result<Unit> {
        val ip = ipInput.trim()
        val parts = ip.split(".")
        if (parts.size != 4 || parts.any { (it.toIntOrNull() ?: -1) !in 0..255 } || port !in 1..65535) {
            return Result.failure(IllegalArgumentException("Enter a valid IPv4 address and UDP port (1–65535)."))
        }
        _state.update { cur ->
            cur.copy(upstream = cur.upstream.copy(protocol = "udp", selectedId = "custom-udp", customUdpIp = ip, customUdpPort = port))
        }
        persist()
        return Result.success(Unit)
    }

    fun updateFallbackUpstream(enabled: Boolean? = null, server: String? = null, timeoutMs: Int? = null) {
        _state.update { cur ->
            cur.copy(upstream = cur.upstream.copy(
                fallbackEnabled = enabled ?: cur.upstream.fallbackEnabled,
                fallbackServer = server ?: cur.upstream.fallbackServer,
                fallbackTimeoutMs = timeoutMs ?: cur.upstream.fallbackTimeoutMs
            ))
        }
        persist()
    }

    fun currentPrimaryUpstreamEndpoint(): String {
        val up = _state.value.upstream
        return if (up.protocol == "doh") {
            if (up.selectedId == "custom-doh" && up.customDohUrl.isNotBlank()) up.customDohUrl
            else ShieldCatalog.DOH_PRESETS.firstOrNull { it.id == up.selectedId }?.endpoint
                ?: ShieldCatalog.DOH_PRESETS.first().endpoint
        } else {
            val (host, port) = if (up.selectedId == "custom-udp" && up.customUdpIp.isNotBlank()) {
                up.customUdpIp to up.customUdpPort
            } else {
                val p = ShieldCatalog.UDP_PRESETS.firstOrNull { it.id == up.selectedId } ?: ShieldCatalog.UDP_PRESETS.first()
                p.endpoint to p.port
            }
            "udp://$host:$port"
        }
    }

    /**
     * Probes multiple DoH or UDP upstream endpoints in parallel with real RFC-1035 wire packets.
     */
    fun probeEndpointsSync(endpoints: List<String>): Pair<List<ProbeResultItem>, String> {
        val targets = endpoints.map { it.trim() }.filter { it.isNotEmpty() }
            .ifEmpty { listOf(currentPrimaryUpstreamEndpoint()) }
        val probeWire = DnsCodec.buildQuery(0x2468, "example.com", DnsCodec.TYPE_A)
        val exec = Executors.newFixedThreadPool(minOf(6, max(1, targets.size)))
        return try {
            val tasks = targets.map { ep ->
                Callable {
                    val startNs = System.nanoTime()
                    try {
                        val reply = if (ep.startsWith("https://")) {
                            queryDohWire(ep, probeWire, 2200)
                        } else {
                            val clean = ep.removePrefix("udp://")
                            val host = clean.substringBefore(':').trim()
                            val port = clean.substringAfter(':', "53").toIntOrNull() ?: 53
                            queryUdpWire(host, port, probeWire, 2200)
                        }
                        val ms = (((System.nanoTime() - startNs) / 100_000.0).roundToInt() / 10.0).coerceAtLeast(0.5)
                        if (reply != null && reply.size >= 12) {
                            ProbeResultItem(ep, ms, true)
                        } else {
                            ProbeResultItem(ep, ms, false, "timeout or empty DNS response")
                        }
                    } catch (e: Exception) {
                        val ms = (((System.nanoTime() - startNs) / 100_000.0).roundToInt() / 10.0)
                        ProbeResultItem(ep, ms, false, e.message ?: "probe failed")
                    }
                }
            }
            val results = exec.invokeAll(tasks).map { it.get() }
            val fastest = results.filter { it.reachable }.minByOrNull { it.latencyMs }?.endpoint ?: ""
            Pair(results, fastest)
        } finally {
            exec.shutdownNow()
        }
    }

    fun updateSafeSearch(
        master: Boolean? = null,
        google: Boolean? = null,
        bing: Boolean? = null,
        duckduckgo: Boolean? = null,
        youtube: Boolean? = null,
        youtubeLevel: String? = null
    ) {
        _state.update { cur ->
            cur.copy(safeSearch = cur.safeSearch.copy(
                master = master ?: cur.safeSearch.master,
                google = google ?: cur.safeSearch.google,
                bing = bing ?: cur.safeSearch.bing,
                duckduckgo = duckduckgo ?: cur.safeSearch.duckduckgo,
                youtube = youtube ?: cur.safeSearch.youtube,
                youtubeLevel = youtubeLevel ?: cur.safeSearch.youtubeLevel
            ))
        }
        flushCache()
        persist()
    }

    fun updateEngineSettings(
        dnssec: Boolean? = null,
        ecs: Boolean? = null,
        cnameUncloaking: Boolean? = null,
        rebindingGuard: Boolean? = null,
        cacheEnabled: Boolean? = null,
        cacheSize: String? = null,
        queryLogging: Boolean? = null,
        logRetention: String? = null,
        ipv6Enabled: Boolean? = null,
        blockStyle: String? = null
    ) {
        val prevIpv6 = _state.value.settings.ipv6Enabled
        _state.update { cur ->
            cur.copy(settings = cur.settings.copy(
                dnssec = dnssec ?: cur.settings.dnssec,
                ecs = ecs ?: cur.settings.ecs,
                cnameUncloaking = cnameUncloaking ?: cur.settings.cnameUncloaking,
                rebindingGuard = rebindingGuard ?: cur.settings.rebindingGuard,
                cacheEnabled = cacheEnabled ?: cur.settings.cacheEnabled,
                cacheSize = cacheSize ?: cur.settings.cacheSize,
                queryLogging = queryLogging ?: cur.settings.queryLogging,
                logRetention = logRetention ?: cur.settings.logRetention,
                ipv6Enabled = ipv6Enabled ?: cur.settings.ipv6Enabled,
                blockStyle = blockStyle?.let { normalizeBlockMode(it) } ?: cur.settings.blockStyle
            ))
        }
        if (cacheEnabled == false) flushCache()
        persist()
        if (ipv6Enabled != null && ipv6Enabled != prevIpv6) {
            requestVpnReloadIfRunning()
        }
    }

    fun flushCache() {
        synchronized(cacheLock) {
            dnsCache.clear()
        }
    }

    /* ======================================================================
       REAL DNS PACKET EVALUATION, CACHE & UPSTREAM FORWARDING
       ====================================================================== */
    fun evaluateDomain(
        rawDomain: String,
        clientIp: String = "10.111.222.1",
        nowCal: Calendar = Calendar.getInstance()
    ): EvalDecision {
        val dom = DnsCodec.normalizeDomain(rawDomain)
        if (dom.isEmpty()) return EvalDecision.Allow("Empty")
        if (dom == "use-application-dns.net") {
            return EvalDecision.Block("doh-canary-guard", forceNxDomain = true)
        }

        val st = _state.value
        if (st.pauseActive && System.currentTimeMillis() < st.pauseEndsAtMs) {
            return EvalDecision.Allow("protection-paused")
        }

        val device = st.devices.firstOrNull { it.ip == clientIp } ?: st.devices.firstOrNull()
        if (device != null) {
            if (device.profile.equals("Off", ignoreCase = true)) {
                return EvalDecision.Allow("device-profile-off")
            }
            if (device.dailyLimit > 0 && device.queriesToday >= device.dailyLimit) {
                return EvalDecision.Block("device-daily-limit")
            }
            if (device.bedtimeEnabled && isWithinBedtime(nowCal, device.bedtimeStart, device.bedtimeEnd)) {
                return EvalDecision.Block("bedtime-schedule (${device.name})")
            }
        }

        // 1. Custom Allowlist takes precedence over blocklists & service blockers
        if (st.allowRules.any { domainMatchesPattern(dom, it.domain) }) {
            return EvalDecision.Allow("custom-allowlist")
        }

        // 2. Custom Block Rules
        if (st.blockRules.any { domainMatchesPattern(dom, it.domain) }) {
            return EvalDecision.Block("custom-block-rule")
        }

        // 3. 38 Service Blockers (+ device strictness overrides)
        val isKids = device?.profile.equals("Kids", ignoreCase = true)
        val isStrict = device?.profile.equals("Strict", ignoreCase = true)
        for (svc in st.services) {
            val activeForDevice = svc.blocked ||
                (isKids && (svc.category == "Adult & Gambling" || svc.category == "Privacy Bypass")) ||
                (isStrict && svc.category == "Privacy Bypass")
            if (activeForDevice && svc.domains.any { d -> dom == d || dom.endsWith(".$d") }) {
                return EvalDecision.Block(if (svc.blocked) "service:${svc.id}" else "profile-${device?.profile?.lowercase()}:${svc.id}")
            }
        }

        // 4. Enabled Blocklists (built-in curated rules + downloaded remote host domains)
        for (bl in st.blocklists) {
            if (!bl.enabled) continue
            val seeds = ShieldCatalog.LIST_SEED_DOMAINS[bl.id]
            if (seeds != null && seeds.any { d -> dom == d || dom.endsWith(".$d") }) {
                return EvalDecision.Block("blocklist:${bl.name}")
            }
        }
        if (st.blocklists.any { it.enabled } && matchesRemoteDomainMap(dom)) {
            return EvalDecision.Block("blocklist:remote-feed")
        }

        // 5. SafeSearch CNAME Rewrites
        val enforceSafe = st.safeSearch.master || isKids
        if (enforceSafe) {
            when (dom) {
                "google.com", "www.google.com" ->
                    if (isKids || st.safeSearch.google) return EvalDecision.RewriteCname("forcesafesearch.google.com", "safesearch:google")
                "bing.com", "www.bing.com" ->
                    if (isKids || st.safeSearch.bing) return EvalDecision.RewriteCname("strict.bing.com", "safesearch:bing")
                "duckduckgo.com", "www.duckduckgo.com" ->
                    if (isKids || st.safeSearch.duckduckgo) return EvalDecision.RewriteCname("safe.duckduckgo.com", "safesearch:duckduckgo")
                "youtube.com", "www.youtube.com", "m.youtube.com" ->
                    if (isKids || st.safeSearch.youtube) {
                        val target = if (st.safeSearch.youtubeLevel.equals("Moderate", true))
                            "restrictmoderate.youtube.com" else "restrict.youtube.com"
                        return EvalDecision.RewriteCname(target, "safesearch:youtube")
                    }
            }
        }

        return EvalDecision.Allow(activeUpstreamSummary())
    }

    /**
     * Evaluates and resolves a raw DNS wire query packet from ShieldVpnService TUN interface.
     */
    fun processDnsQueryWire(queryWire: ByteArray, clientIp: String = "10.111.222.1"): ByteArray {
        val startNs = System.nanoTime()
        val q = DnsCodec.parseDnsQuery(queryWire) ?: return queryWire
        val st = _state.value

        // IPv6 disable handling (RFC 4074 empty NOERROR)
        if (!st.settings.ipv6Enabled && q.qtype == DnsCodec.TYPE_AAAA) {
            val reply = DnsCodec.buildEmptyNoDataResponse(queryWire, q)
            recordDnsEvent(q.name, q.qtypeName, clientIp, "allowed", "ipv6-disabled", reply, startNs)
            return reply
        }

        when (val dec = evaluateDomain(q.name, clientIp)) {
            is EvalDecision.Block -> {
                val mode = if (dec.forceNxDomain) "nxdomain" else normalizeBlockMode(st.settings.blockStyle)
                val reply = DnsCodec.buildBlockResponse(queryWire, q, mode)
                recordDnsEvent(q.name, q.qtypeName, clientIp, "blocked", dec.reason, reply, startNs)
                return reply
            }
            is EvalDecision.RewriteCname -> {
                val reply = DnsCodec.buildSafeSearchCnameResponse(queryWire, q, dec.target)
                recordDnsEvent(q.name, q.qtypeName, clientIp, "allowed", dec.reason, reply, startNs)
                return reply
            }
            is EvalDecision.Allow -> {
                val cacheKey = "${q.name}:${q.qtype}"
                if (st.settings.cacheEnabled) {
                    val cachedWire = synchronized(cacheLock) {
                        val hit = dnsCache[cacheKey]
                        if (hit != null && System.currentTimeMillis() < hit.expiresAtMs) hit.wire
                        else {
                            if (hit != null) dnsCache.remove(cacheKey)
                            null
                        }
                    }
                    if (cachedWire != null) {
                        val rewritten = DnsCodec.rewriteTransactionId(cachedWire, q.id)
                        recordDnsEvent(q.name, q.qtypeName, clientIp, "cached", "lru-ram-cache", rewritten, startNs)
                        return rewritten
                    }
                }

                val upstreamWire = forwardToConfiguredUpstream(queryWire)
                if (upstreamWire != null && upstreamWire.size >= 12) {
                    val answers = DnsCodec.extractAnswersSummary(upstreamWire)

                    // CNAME Uncloaking check on CNAME answers
                    if (st.settings.cnameUncloaking) {
                        for (ans in answers) {
                            if (ans.contains('.') && !ans.first().isDigit() && !ans.contains(':')) {
                                val cnameDec = evaluateDomain(ans, clientIp)
                                if (cnameDec is EvalDecision.Block) {
                                    val blkReply = DnsCodec.buildBlockResponse(queryWire, q, normalizeBlockMode(st.settings.blockStyle))
                                    recordDnsEvent(q.name, q.qtypeName, clientIp, "blocked", "cname-uncloaked:$ans", blkReply, startNs, isThreat = true)
                                    return blkReply
                                }
                            }
                        }
                    }

                    // DNS Rebinding Guard check on private/loopback IPv4 answers
                    if (st.settings.rebindingGuard && !q.name.endsWith(".local") && !q.name.endsWith(".lan")) {
                        if (answers.any { DnsCodec.isPrivateOrLoopbackIpv4(it) }) {
                            val blkReply = DnsCodec.buildBlockResponse(queryWire, q, "refused")
                            recordDnsEvent(q.name, q.qtypeName, clientIp, "blocked", "dns-rebinding-guard", blkReply, startNs, isThreat = true)
                            return blkReply
                        }
                    }

                    if (st.settings.cacheEnabled) {
                        val rcode = DnsCodec.extractRCode(upstreamWire)
                        if (rcode == DnsCodec.RCODE_NOERROR || rcode == DnsCodec.RCODE_NXDOMAIN) {
                            synchronized(cacheLock) {
                                dnsCache[cacheKey] = CachedDnsEntry(upstreamWire, System.currentTimeMillis() + 180_000L)
                            }
                        }
                    }
                    val finalReply = DnsCodec.rewriteTransactionId(upstreamWire, q.id)
                    recordDnsEvent(q.name, q.qtypeName, clientIp, "allowed", dec.reason, finalReply, startNs)
                    return finalReply
                }

                val failReply = DnsCodec.buildServFailResponse(queryWire, q)
                recordDnsEvent(q.name, q.qtypeName, clientIp, "allowed", "upstream-timeout", failReply, startNs)
                return failReply
            }
        }
    }

    private fun forwardToConfiguredUpstream(queryWire: ByteArray): ByteArray? {
        upstreamOverrideForTests?.let { return it(queryWire) }

        val up = _state.value.upstream
        val timeout = up.fallbackTimeoutMs.coerceIn(800, 6000)

        val primaryReply = if (up.protocol == "doh") {
            val url = if (up.selectedId == "custom-doh" && up.customDohUrl.isNotBlank()) up.customDohUrl
            else ShieldCatalog.DOH_PRESETS.firstOrNull { it.id == up.selectedId }?.endpoint
                ?: ShieldCatalog.DOH_PRESETS.first().endpoint
            queryDohWire(url, queryWire, timeout)
        } else {
            val (host, port) = if (up.selectedId == "custom-udp" && up.customUdpIp.isNotBlank()) {
                up.customUdpIp to up.customUdpPort
            } else {
                val p = ShieldCatalog.UDP_PRESETS.firstOrNull { it.id == up.selectedId } ?: ShieldCatalog.UDP_PRESETS.first()
                p.endpoint to p.port
            }
            queryUdpWire(host, port, queryWire, timeout)
        }

        if (primaryReply != null && primaryReply.size >= 12) {
            val rc = DnsCodec.extractRCode(primaryReply)
            if (rc != DnsCodec.RCODE_SERVFAIL && rc != DnsCodec.RCODE_REFUSED) return primaryReply
        }

        if (up.fallbackEnabled && up.fallbackServer.isNotBlank()) {
            val fb = up.fallbackServer.trim()
            return if (fb.startsWith("https://")) {
                queryDohWire(fb, queryWire, timeout)
            } else {
                val clean = fb.removePrefix("udp://")
                val host = clean.substringBefore(':').ifBlank { "9.9.9.9" }
                val port = clean.substringAfter(':', "53").toIntOrNull() ?: 53
                queryUdpWire(host, port, queryWire, timeout)
            }
        }
        return primaryReply
    }

    private fun queryDohWire(endpointUrl: String, queryWire: ByteArray, timeoutMs: Int): ByteArray? {
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(endpointUrl).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                doOutput = true
                setRequestProperty("Content-Type", "application/dns-message")
                setRequestProperty("Accept", "application/dns-message")
                setRequestProperty("User-Agent", "ShieldDNS-Android/3.0")
            }
            conn.outputStream.use { it.write(queryWire) }
            if (conn.responseCode == HttpURLConnection.HTTP_OK) {
                conn.inputStream.use { it.readBytes() }
            } else null
        } catch (_: Exception) {
            null
        } finally {
            conn?.disconnect()
        }
    }

    private fun queryUdpWire(host: String, port: Int, queryWire: ByteArray, timeoutMs: Int): ByteArray? {
        var socket: DatagramSocket? = null
        return try {
            socket = DatagramSocket()
            socketProtector?.invoke(socket)
            socket.soTimeout = timeoutMs
            val addr = InetAddress.getByName(host)
            val reqPkt = DatagramPacket(queryWire, queryWire.size, addr, port)
            socket.send(reqPkt)
            val buf = ByteArray(4096)
            val respPkt = DatagramPacket(buf, buf.size)
            socket.receive(respPkt)
            if (respPkt.length >= 12) buf.copyOf(respPkt.length) else null
        } catch (_: Exception) {
            null
        } finally {
            try { socket?.close() } catch (_: Exception) {}
        }
    }

    private fun recordDnsEvent(
        domain: String,
        qtype: String,
        clientIp: String,
        status: String,
        reason: String,
        replyWire: ByteArray,
        startNs: Long,
        isThreat: Boolean = false
    ) {
        val elapsedMs = (((System.nanoTime() - startNs) / 10_000.0).roundToInt() / 100.0).coerceAtLeast(0.1)
        val now = Date()
        val nowStr = SimpleDateFormat("HH:mm:ss", Locale.US).format(now)
        val isoFmt = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        val minLbl = SimpleDateFormat("HH:mm", Locale.US).format(now)
        val rcodeStr = DnsCodec.rcodeName(DnsCodec.extractRCode(replyWire))
        val answers = DnsCodec.extractAnswersSummary(replyWire)

        val devName = _state.value.devices.firstOrNull { it.ip == clientIp }?.name ?: "This Android Device"
        val entry = QueryLogEntry(
            id = logIdGen.getAndIncrement(),
            time = nowStr,
            timestampIso = isoFmt.format(now),
            domain = domain,
            device = devName,
            deviceIp = clientIp,
            qtype = qtype,
            status = status,
            reason = reason,
            rcode = rcodeStr,
            answers = answers,
            latencyMs = elapsedMs
        )

        _state.update { cur ->
            val newTot = cur.totalQueries + 1
            val isBlk = status == "blocked"
            val isCch = status == "cached"
            val newBlk = cur.blockedQueries + (if (isBlk) 1 else 0)
            val newCch = cur.cachedQueries + (if (isCch) 1 else 0)
            val newThr = cur.threatsDetected + (if (isThreat) 1 else 0)
            val nextAvg = if (cur.totalQueries == 0L) elapsedMs else ((cur.avgLatencyMs * 0.85) + (elapsedMs * 0.15))

            val updatedTop = if (isBlk) {
                val m = cur.topBlocked.toMutableMap()
                m[domain] = (m[domain] ?: 0) + 1
                m
            } else cur.topBlocked

            val updatedTimeline = cur.timeline.toMutableList()
            if (updatedTimeline.isNotEmpty() && updatedTimeline.last().label == minLbl) {
                val last = updatedTimeline.last()
                updatedTimeline[updatedTimeline.lastIndex] = last.copy(
                    allowed = last.allowed + (if (!isBlk) 1 else 0),
                    blocked = last.blocked + (if (isBlk) 1 else 0)
                )
            } else {
                updatedTimeline.add(TimePoint(minLbl, if (!isBlk) 1 else 0, if (isBlk) 1 else 0))
                if (updatedTimeline.size > 24) updatedTimeline.removeAt(0)
            }

            val updatedDevs = cur.devices.mapIndexed { idx, d ->
                if (d.ip == clientIp || (idx == 0 && cur.devices.none { it.ip == clientIp })) {
                    d.copy(
                        queriesToday = d.queriesToday + 1,
                        blockedToday = d.blockedToday + (if (isBlk) 1 else 0)
                    )
                } else d
            }

            val updatedLogs = if (cur.settings.queryLogging) {
                (listOf(entry) + cur.logs).take(150)
            } else cur.logs

            cur.copy(
                totalQueries = newTot,
                blockedQueries = newBlk,
                allowedQueries = max(0L, newTot - newBlk),
                cachedQueries = newCch,
                threatsDetected = newThr,
                avgLatencyMs = nextAvg,
                topBlocked = updatedTop,
                timeline = updatedTimeline,
                devices = updatedDevs,
                logs = updatedLogs
            )
        }
        persist()
    }

    fun activeUpstreamSummary(): String {
        val up = _state.value.upstream
        return if (up.protocol == "doh") {
            val name = if (up.selectedId == "custom-doh") "Custom"
            else ShieldCatalog.DOH_PRESETS.firstOrNull { it.id == up.selectedId }?.name?.removeSuffix(" DNS") ?: "Cloudflare"
            "DoH • $name"
        } else {
            val name = if (up.selectedId == "custom-udp") up.customUdpIp.ifBlank { "Custom" }
            else ShieldCatalog.UDP_PRESETS.firstOrNull { it.id == up.selectedId }?.name?.removeSuffix(" UDP") ?: "AdGuard"
            "UDP • $name"
        }
    }

    fun totalActiveListDomains(): Int =
        _state.value.blocklists.filter { it.enabled }.sumOf { it.domains }

    private fun domainMatchesPattern(domain: String, pattern: String): Boolean {
        val p = pattern.lowercase().removePrefix("*.")
        return domain == p || domain.endsWith(".$p")
    }

    private fun matchesRemoteDomainMap(domain: String): Boolean {
        if (remoteDownloadedDomains.isEmpty()) return false
        var cur = domain
        while (true) {
            if (remoteDownloadedDomains.containsKey(cur)) return true
            val dot = cur.indexOf('.')
            if (dot < 0) return false
            cur = cur.substring(dot + 1)
        }
    }

    private fun extractDomainFromFilterLine(rawLine: String): String? {
        val t = rawLine.trim()
        if (t.isEmpty() || t.startsWith("#") || t.startsWith("!") || t.startsWith("[") || t.startsWith("@@")) return null
        if (t.contains("##") || t.contains("\$badfilter")) return null
        val parts = t.split(Regex("\\s+"))
        val token = if (parts.size >= 2 && (parts[0] == "0.0.0.0" || parts[0] == "127.0.0.1")) parts[1]
        else t.substringBefore('$').removePrefix("||").removePrefix("*.").substringBefore('^').substringBefore('/')
        val clean = DnsCodec.normalizeDomain(token)
        return if (clean.contains('.') && !clean.contains('*') && clean != "localhost") clean else null
    }

    private fun isWithinBedtime(cal: Calendar, startStr: String, endStr: String): Boolean {
        val s = parseHhMm(startStr) ?: return false
        val e = parseHhMm(endStr) ?: return false
        val cur = cal.get(Calendar.HOUR_OF_DAY) * 60 + cal.get(Calendar.MINUTE)
        return if (s <= e) cur in s until e else (cur >= s || cur < e)
    }

    private fun parseHhMm(str: String): Int? {
        val p = str.trim().split(":")
        if (p.size != 2) return null
        val h = p[0].toIntOrNull() ?: return null
        val m = p[1].toIntOrNull() ?: return null
        return if (h in 0..23 && m in 0..59) h * 60 + m else null
    }

    private fun maxCacheEntries(sizePreset: String): Int = when (sizePreset) {
        "32 MB" -> 2500
        "64 MB" -> 5000
        "256 MB" -> 20000
        else -> 10000
    }
}
