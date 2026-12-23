package com.ruhulamin.shielddns

import org.json.JSONArray
import org.json.JSONObject
import java.net.URLDecoder
import kotlin.math.max
import kotlin.math.roundToInt

interface AndroidVpnController {
    fun requestStartVpn()
    fun requestStopVpn()
    fun requestUpdateCheck(): String
}

/**
 * In-process JSON API router bridging the shared unified UI (assets/ui.html) directly to
 * ShieldDnsEngine and ShieldVpnService without mock data or network socket overhead.
 */
object AndroidApiBridge {

    fun handleRequest(
        methodRaw: String,
        pathAndQuery: String,
        bodyJson: String,
        vpnController: AndroidVpnController? = null
    ): String {
        val method = methodRaw.trim().uppercase().ifEmpty { "GET" }
        val path = pathAndQuery.substringBefore('?').trim()
        val queryParams = parseQueryString(pathAndQuery.substringAfter('?', ""))

        return try {
            when (path) {
                "/api/overview" -> buildOverviewJson().toString()
                "/api/querylog" -> handleQueryLog(method, queryParams).toString()
                "/api/pause" -> handlePause(method, bodyJson).toString()
                "/api/cache/flush" -> {
                    ShieldDnsEngine.flushCache()
                    JSONObject().put("flushed", true).toString()
                }
                "/api/rules" -> handleRules(method, bodyJson).toString()
                "/api/services" -> handleServices(method, bodyJson).toString()
                "/api/blocklists" -> handleBlocklists(method, bodyJson).toString()
                "/api/blocklists/reload" -> {
                    ShieldDnsEngine.refreshAllBlocklists()
                    JSONObject().put("reloaded", true).toString()
                }
                "/api/devices" -> handleDevices(method, bodyJson).toString()
                "/api/apps" -> handleApps(method, bodyJson).toString()
                "/api/upstreams" -> handleUpstreams(method, bodyJson).toString()
                "/api/upstreams/bench" -> handleUpstreamsBench(bodyJson).toString()
                "/api/settings" -> handleSettings(method, bodyJson).toString()
                "/api/stats/reset" -> {
                    ShieldDnsEngine.resetStats()
                    JSONObject().put("reset", true).toString()
                }
                "/api/test" -> handleTestDomain(queryParams).toString()
                "/resolve" -> handleResolve(queryParams).toString()
                "/api/vpn" -> handleVpn(bodyJson, vpnController).toString()
                "/api/update/check" -> {
                    val msg = vpnController?.requestUpdateCheck() ?: "Checking GitHub Releases for updates..."
                    JSONObject().put("ok", true).put("message", msg).toString()
                }
                else -> JSONObject().put("error", "Unknown endpoint: $path").toString()
            }
        } catch (e: IllegalArgumentException) {
            JSONObject().put("error", e.message ?: "Invalid request").toString()
        } catch (e: Exception) {
            JSONObject().put("error", e.message ?: "Engine error").toString()
        }
    }

    private fun buildOverviewJson(): JSONObject {
        val st = ShieldDnsEngine.state.value
        val nowMs = System.currentTimeMillis()
        val pauseRemS = if (st.pauseActive && st.pauseEndsAtMs > nowMs) {
            ((st.pauseEndsAtMs - nowMs + 999L) / 1000L).toInt()
        } else 0
        val pauseTotS = if (st.pauseDurationMs > 0) (st.pauseDurationMs / 1000L).toInt() else pauseRemS

        val blockPct = if (st.totalQueries > 0) ((st.blockedQueries * 1000.0 / st.totalQueries).roundToInt() / 10.0) else 0.0
        val cachePct = if (st.totalQueries > 0) ((st.cachedQueries * 1000.0 / st.totalQueries).roundToInt() / 10.0) else 0.0

        val timelineArr = JSONArray()
        st.timeline.forEach { tp ->
            timelineArr.put(JSONObject().apply {
                put("minute", tp.label)
                put("total", tp.allowed + tp.blocked)
                put("allowed", tp.allowed)
                put("blocked", tp.blocked)
            })
        }

        val topBlockedArr = JSONArray()
        st.topBlocked.entries.sortedByDescending { it.value }.take(10).forEach { (dom, cnt) ->
            topBlockedArr.put(JSONObject().put("name", dom).put("count", cnt))
        }

        val summaryObj = JSONObject().apply {
            put("totalQueries", st.totalQueries)
            put("blockedQueries", st.blockedQueries)
            put("allowedQueries", max(0L, st.totalQueries - st.blockedQueries))
            put("cachedQueries", st.cachedQueries)
            put("threatsDetected", st.threatsDetected)
            put("blockPercent", blockPct)
            put("cachePercent", cachePct)
            put("avgLatencyMs", (st.avgLatencyMs * 10.0).roundToInt() / 10.0)
            put("uptimeSeconds", ShieldDnsEngine.uptimeSeconds())
            put("timeline", timelineArr)
            put("topBlocked", topBlockedArr)
        }

        val primaryEp = ShieldDnsEngine.currentPrimaryUpstreamEndpoint()
        val upListArr = JSONArray().put(primaryEp)

        val blocklistsArr = JSONArray()
        st.blocklists.forEach { b ->
            blocklistsArr.put(JSONObject().apply {
                put("id", b.id)
                put("name", b.name)
                put("category", b.category)
                put("desc", b.desc)
                put("url", b.url)
                put("enabled", b.enabled)
                put("custom", b.custom)
                put("domains", b.domains)
                put("updated", b.updated)
            })
        }

        val catalogArr = JSONArray()
        val blockedServiceIds = JSONArray()
        st.services.forEach { svc ->
            if (svc.blocked) blockedServiceIds.put(svc.id)
            catalogArr.put(JSONObject().apply {
                put("id", svc.id)
                put("name", svc.name)
                put("category", svc.category)
                put("code", svc.code)
                put("domain", svc.domain)
                put("domains", JSONArray(svc.domains))
            })
        }

        val devicesArr = JSONArray()
        st.devices.forEach { d ->
            devicesArr.put(JSONObject().apply {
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

        return JSONObject().apply {
            put("platform", "android")
            put("vpnRunning", st.vpnRunning)
            put("summary", summaryObj)
            put("cache", JSONObject().put("entries", ShieldDnsEngine.cacheEntryCount()).put("enabled", st.settings.cacheEnabled))
            put("filter", JSONObject().put("blockRules", ShieldDnsEngine.totalActiveListDomains() + st.blockRules.size).put("allowRules", st.allowRules.size))
            put("upstreamList", upListArr)
            put("upstreamConfig", JSONObject().apply {
                put("upstreams", upListArr)
                put("strategy", "failover")
                put("timeoutMs", st.upstream.fallbackTimeoutMs)
                put("fallbackEnabled", st.upstream.fallbackEnabled)
                put("fallbackUpstream", st.upstream.fallbackServer)
            })
            put("paused", pauseRemS > 0)
            put("pauseRemainingS", pauseRemS)
            put("pauseTotalS", pauseTotS)
            put("safeSearch", buildSafeSearchJson(st.safeSearch))
            put("settings", buildSettingsJson(st))
            put("blockMode", ShieldDnsEngine.normalizeBlockMode(st.settings.blockStyle))
            put("blocklists", blocklistsArr)
            put("blockedServices", blockedServiceIds)
            put("serviceCatalog", catalogArr)
            put("blockRules", JSONArray(st.blockRules.map { it.domain }))
            put("allowRules", JSONArray(st.allowRules.map { it.domain }))
            put("devices", devicesArr)
            put("apps", appsArr)
            put("dnsListen", "10.111.222.2:53 (TUN)")
        }
    }

    private fun buildSafeSearchJson(ss: SafeSearchConfig): JSONObject = JSONObject().apply {
        put("master", ss.master)
        put("google", ss.google)
        put("bing", ss.bing)
        put("duckduckgo", ss.duckduckgo)
        put("youtube", ss.youtube)
        put("youtubeLevel", ss.youtubeLevel)
    }

    private fun buildSettingsJson(st: DashboardState): JSONObject = JSONObject().apply {
        put("themeId", st.themeId)
        put("dnssec", st.settings.dnssec)
        put("ecs", st.settings.ecs)
        put("cnameUncloaking", st.settings.cnameUncloaking)
        put("rebindingGuard", st.settings.rebindingGuard)
        put("cacheEnabled", st.settings.cacheEnabled)
        put("cacheSize", st.settings.cacheSize)
        put("queryLogging", st.settings.queryLogging)
        put("logRetention", st.settings.logRetention)
        put("ipv6Enabled", st.settings.ipv6Enabled)
        put("blockMode", ShieldDnsEngine.normalizeBlockMode(st.settings.blockStyle))
    }

    private fun handleQueryLog(method: String, params: Map<String, String>): JSONObject {
        if (method == "DELETE") {
            ShieldDnsEngine.clearQueryLog()
            return JSONObject().put("events", JSONArray()).put("cleared", true)
        }
        val st = ShieldDnsEngine.state.value
        val search = (params["search"] ?: "").trim().lowercase()
        val statusFilter = (params["status"] ?: "all").trim().lowercase()
        val typeFilter = (params["type"] ?: "all").trim().uppercase()
        val limit = (params["limit"]?.toIntOrNull() ?: 100).coerceIn(1, 200)

        val filtered = st.logs.filter { ev ->
            val statusOk = when (statusFilter) {
                "", "all" -> true
                "blocked" -> ev.status == "blocked"
                "cached" -> ev.status == "cached"
                "allowed" -> ev.status == "allowed"
                else -> ev.status.equals(statusFilter, true)
            }
            val typeOk = (typeFilter.isEmpty() || typeFilter == "ALL" || ev.qtype.equals(typeFilter, true))
            val searchOk = search.isEmpty() ||
                ev.domain.lowercase().contains(search) ||
                ev.deviceIp.lowercase().contains(search) ||
                ev.reason.lowercase().contains(search)
            statusOk && typeOk && searchOk
        }.take(limit)

        val eventsArr = JSONArray()
        filtered.forEach { ev ->
            eventsArr.put(JSONObject().apply {
                put("id", ev.id)
                put("timestamp", ev.timestampIso.ifEmpty { "2026-12-23T${ev.time}Z" })
                put("domain", ev.domain)
                put("clientIp", ev.deviceIp)
                put("protocol", "tun-udp")
                put("qtype", ev.qtype)
                put("status", ev.status)
                put("reason", ev.reason)
                put("rcode", ev.rcode)
                put("answers", JSONArray(ev.answers))
                put("latencyMs", ev.latencyMs)
            })
        }
        return JSONObject().put("events", eventsArr).put("loggingEnabled", st.settings.queryLogging)
    }

    private fun handlePause(method: String, bodyJson: String): JSONObject {
        if (method == "POST") {
            val req = parseBody(bodyJson)
            val mins = req.optInt("minutes", 0)
            ShieldDnsEngine.pauseProtection(mins)
        }
        val st = ShieldDnsEngine.state.value
        val remS = if (st.pauseActive && st.pauseEndsAtMs > System.currentTimeMillis()) {
            ((st.pauseEndsAtMs - System.currentTimeMillis() + 999L) / 1000L).toInt()
        } else 0
        val totS = if (st.pauseDurationMs > 0) (st.pauseDurationMs / 1000L).toInt() else remS
        return JSONObject()
            .put("paused", remS > 0)
            .put("pauseRemainingS", remS)
            .put("pauseTotalS", totS)
    }

    private fun handleRules(method: String, bodyJson: String): JSONObject {
        when (method) {
            "POST" -> {
                val req = parseBody(bodyJson)
                val rawRule = req.optString("rule", "").trim()
                val isAllow = rawRule.startsWith("@@")
                ShieldDnsEngine.addCustomRule(isBlock = !isAllow, rawDomain = rawRule).getOrThrow()
            }
            "DELETE" -> {
                val req = parseBody(bodyJson)
                val rawRule = req.optString("rule", "").trim()
                val isAllow = rawRule.startsWith("@@")
                ShieldDnsEngine.removeCustomRule(isBlock = !isAllow, rawDomain = rawRule)
            }
        }
        val st = ShieldDnsEngine.state.value
        return JSONObject()
            .put("blockRules", JSONArray(st.blockRules.map { it.domain }))
            .put("allowRules", JSONArray(st.allowRules.map { it.domain }))
    }

    private fun handleServices(method: String, bodyJson: String): JSONObject {
        if (method == "POST") {
            val req = parseBody(bodyJson)
            val blocked = req.optBoolean("blocked", false)
            val idsArr = req.optJSONArray("ids")
            if (idsArr != null) {
                val ids = (0 until idsArr.length()).map { idsArr.optString(it) }.filter { it.isNotBlank() }
                ShieldDnsEngine.setServicesBulk(ids, blocked)
            } else {
                val id = req.optString("id", "").trim()
                if (id.isNotEmpty()) ShieldDnsEngine.setServiceBlocked(id, blocked)
            }
        }
        val st = ShieldDnsEngine.state.value
        return JSONObject()
            .put("blockedServices", JSONArray(st.services.filter { it.blocked }.map { it.id }))
    }

    private fun handleBlocklists(method: String, bodyJson: String): JSONObject {
        when (method) {
            "POST" -> {
                val req = parseBody(bodyJson)
                val id = req.optString("id", "").trim()
                if (id.isNotEmpty() && req.has("enabled")) {
                    ShieldDnsEngine.setBlocklistEnabled(id, req.optBoolean("enabled", true))
                } else {
                    val name = req.optString("name", "")
                    val url = req.optString("url", "")
                    val cat = req.optString("category", "Custom")
                    ShieldDnsEngine.addCustomBlocklist(name, url, cat).getOrThrow()
                }
            }
            "DELETE" -> {
                val req = parseBody(bodyJson)
                val id = req.optString("id", "").trim()
                if (id.isNotEmpty()) ShieldDnsEngine.removeCustomBlocklist(id)
            }
        }
        return JSONObject().put("ok", true)
    }

    private fun handleDevices(method: String, bodyJson: String): JSONObject {
        when (method) {
            "POST", "PUT", "PATCH" -> {
                val req = parseBody(bodyJson)
                val id = req.optString("id", "").trim()
                if (id.isNotEmpty()) {
                    ShieldDnsEngine.updateDevice(
                        id = id,
                        name = if (req.has("name")) req.optString("name") else null,
                        online = if (req.has("online")) req.optBoolean("online") else null,
                        profile = if (req.has("profile")) req.optString("profile") else null,
                        dailyLimit = if (req.has("dailyLimit")) req.optInt("dailyLimit", 0) else null,
                        bedtimeEnabled = if (req.has("bedtimeEnabled")) req.optBoolean("bedtimeEnabled") else null,
                        bedtimeStart = if (req.has("bedtimeStart")) req.optString("bedtimeStart") else null,
                        bedtimeEnd = if (req.has("bedtimeEnd")) req.optString("bedtimeEnd") else null
                    )
                } else {
                    ShieldDnsEngine.registerDevice(
                        name = req.optString("name", ""),
                        ip = req.optString("ip", ""),
                        mac = req.optString("mac", ""),
                        type = req.optString("type", "phone"),
                        profile = req.optString("profile", "Standard")
                    ).getOrThrow()
                }
            }
            "DELETE" -> {
                val req = parseBody(bodyJson)
                ShieldDnsEngine.removeDevice(req.optString("id", ""))
            }
        }
        return JSONObject().put("ok", true)
    }

    private fun handleApps(method: String, bodyJson: String): JSONObject {
        when (method) {
            "POST" -> {
                val req = parseBody(bodyJson)
                val id = req.optString("id", "").trim()
                if (id.isNotEmpty() && req.has("bypass") && req.optString("name", "").isBlank()) {
                    ShieldDnsEngine.setAppBypass(id, req.optBoolean("bypass", false))
                } else {
                    ShieldDnsEngine.addAppBypass(
                        name = req.optString("name", ""),
                        pkgInput = req.optString("pkg", ""),
                        category = req.optString("category", "System")
                    ).getOrThrow()
                }
            }
            "DELETE" -> {
                val req = parseBody(bodyJson)
                ShieldDnsEngine.removeAppBypass(req.optString("id", ""))
            }
        }
        return JSONObject().put("ok", true)
    }

    private fun handleUpstreams(method: String, bodyJson: String): JSONObject {
        if (method == "POST") {
            val req = parseBody(bodyJson)
            if (req.has("primary")) {
                ShieldDnsEngine.setPrimaryUpstreamEndpoint(req.optString("primary", "")).getOrThrow()
            }
            if (req.has("fallbackEnabled") || req.has("fallbackUpstream") || req.has("timeoutMs")) {
                ShieldDnsEngine.updateFallbackUpstream(
                    enabled = if (req.has("fallbackEnabled")) req.optBoolean("fallbackEnabled") else null,
                    server = if (req.has("fallbackUpstream")) req.optString("fallbackUpstream") else null,
                    timeoutMs = if (req.has("timeoutMs")) req.optInt("timeoutMs", 2500) else null
                )
            }
        }
        val st = ShieldDnsEngine.state.value
        return JSONObject().apply {
            put("upstreams", JSONArray().put(ShieldDnsEngine.currentPrimaryUpstreamEndpoint()))
            put("fallbackEnabled", st.upstream.fallbackEnabled)
            put("fallbackUpstream", st.upstream.fallbackServer)
            put("timeoutMs", st.upstream.fallbackTimeoutMs)
        }
    }

    private fun handleUpstreamsBench(bodyJson: String): JSONObject {
        val req = parseBody(bodyJson)
        val epsArr = req.optJSONArray("endpoints")
        val eps = if (epsArr != null) {
            (0 until epsArr.length()).map { epsArr.optString(it) }.filter { it.isNotBlank() }
        } else emptyList()
        val (results, fastest) = ShieldDnsEngine.probeEndpointsSync(eps)
        val arr = JSONArray()
        results.forEach { r ->
            arr.put(JSONObject().apply {
                put("endpoint", r.endpoint)
                put("latencyMs", r.latencyMs)
                put("reachable", r.reachable)
                if (r.error.isNotEmpty()) put("error", r.error)
            })
        }
        return JSONObject().put("results", arr).put("fastest", fastest)
    }

    private fun handleSettings(method: String, bodyJson: String): JSONObject {
        if (method == "POST") {
            val req = parseBody(bodyJson)
            if (req.has("themeId")) {
                ShieldDnsEngine.setTheme(req.optString("themeId", "midnight"))
            }
            if (req.has("safeSearchMaster") || req.has("google") || req.has("bing") ||
                req.has("duckduckgo") || req.has("youtube") || req.has("youtubeLevel")
            ) {
                ShieldDnsEngine.updateSafeSearch(
                    master = if (req.has("safeSearchMaster")) req.optBoolean("safeSearchMaster") else null,
                    google = if (req.has("google")) req.optBoolean("google") else null,
                    bing = if (req.has("bing")) req.optBoolean("bing") else null,
                    duckduckgo = if (req.has("duckduckgo")) req.optBoolean("duckduckgo") else null,
                    youtube = if (req.has("youtube")) req.optBoolean("youtube") else null,
                    youtubeLevel = if (req.has("youtubeLevel")) req.optString("youtubeLevel") else null
                )
            }
            if (req.has("dnssec") || req.has("ecs") || req.has("cnameUncloaking") || req.has("rebindingGuard") ||
                req.has("cacheEnabled") || req.has("cacheSize") || req.has("queryLogging") ||
                req.has("logRetention") || req.has("ipv6Enabled") || req.has("blockMode")
            ) {
                ShieldDnsEngine.updateEngineSettings(
                    dnssec = if (req.has("dnssec")) req.optBoolean("dnssec") else null,
                    ecs = if (req.has("ecs")) req.optBoolean("ecs") else null,
                    cnameUncloaking = if (req.has("cnameUncloaking")) req.optBoolean("cnameUncloaking") else null,
                    rebindingGuard = if (req.has("rebindingGuard")) req.optBoolean("rebindingGuard") else null,
                    cacheEnabled = if (req.has("cacheEnabled")) req.optBoolean("cacheEnabled") else null,
                    cacheSize = if (req.has("cacheSize")) req.optString("cacheSize") else null,
                    queryLogging = if (req.has("queryLogging")) req.optBoolean("queryLogging") else null,
                    logRetention = if (req.has("logRetention")) req.optString("logRetention") else null,
                    ipv6Enabled = if (req.has("ipv6Enabled")) req.optBoolean("ipv6Enabled") else null,
                    blockStyle = if (req.has("blockMode")) req.optString("blockMode") else null
                )
            }
        }
        val st = ShieldDnsEngine.state.value
        return JSONObject()
            .put("safeSearch", buildSafeSearchJson(st.safeSearch))
            .put("settings", buildSettingsJson(st))
    }

    private fun handleTestDomain(params: Map<String, String>): JSONObject {
        val domain = DnsCodec.normalizeDomain(params["domain"] ?: "")
        val dec = ShieldDnsEngine.evaluateDomain(domain)
        return JSONObject().apply {
            put("domain", domain)
            put("qtype", "A")
            put("clientIp", "10.111.222.1")
            when (dec) {
                is EvalDecision.Block -> {
                    put("finalStatus", "blocked")
                    put("decision", JSONObject().put("action", "block").put("reason", dec.reason))
                }
                is EvalDecision.RewriteCname -> {
                    put("finalStatus", "rewritten")
                    put("decision", JSONObject().put("action", "rewrite_cname").put("target", dec.target).put("reason", dec.reason))
                }
                is EvalDecision.Allow -> {
                    put("finalStatus", "allowed")
                    put("decision", JSONObject().put("action", "allow").put("reason", dec.reason))
                }
            }
        }
    }

    private fun handleResolve(params: Map<String, String>): JSONObject {
        val domain = DnsCodec.normalizeDomain(params["name"] ?: "")
        if (domain.isEmpty()) throw IllegalArgumentException("missing 'name' parameter")
        val qtype = DnsCodec.parseType(params["type"] ?: "A")
        val reqWire = DnsCodec.buildQuery((Math.random() * 65000).toInt(), domain, qtype)
        val respWire = ShieldDnsEngine.processDnsQueryWire(reqWire, "10.111.222.1")
        val rcode = DnsCodec.extractRCode(respWire)
        val answers = DnsCodec.extractAnswersSummary(respWire)
        val latestLog = ShieldDnsEngine.state.value.logs.firstOrNull()
        return JSONObject().apply {
            put("Status", rcode)
            put("Domain", domain)
            put("Type", DnsCodec.typeName(qtype))
            put("RCode", DnsCodec.rcodeName(rcode))
            put("Action", latestLog?.status ?: "allowed")
            put("Reason", latestLog?.reason ?: "")
            put("Answers", JSONArray(answers))
            put("LatencyMs", latestLog?.latencyMs ?: 0.1)
        }
    }

    private fun handleVpn(bodyJson: String, vpnController: AndroidVpnController?): JSONObject {
        val req = parseBody(bodyJson)
        when (req.optString("action", "start").lowercase()) {
            "stop" -> vpnController?.requestStopVpn() ?: ShieldDnsEngine.syncVpnRunning(false)
            else -> vpnController?.requestStartVpn() ?: ShieldDnsEngine.syncVpnRunning(true)
        }
        return JSONObject()
            .put("vpnRunning", ShieldDnsEngine.state.value.vpnRunning)
            .put("ok", true)
    }

    private fun parseBody(raw: String): JSONObject {
        if (raw.isBlank()) return JSONObject()
        return JSONObject(raw)
    }

    private fun parseQueryString(query: String): Map<String, String> {
        if (query.isBlank()) return emptyMap()
        val out = mutableMapOf<String, String>()
        for (pair in query.split('&')) {
            if (pair.isBlank()) continue
            val k = URLDecoder.decode(pair.substringBefore('='), "UTF-8")
            val v = URLDecoder.decode(pair.substringAfter('=', ""), "UTF-8")
            out[k] = v
        }
        return out
    }
}
