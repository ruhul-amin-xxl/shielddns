package com.ruhulamin.shielddns

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.util.Calendar
import java.util.concurrent.atomic.AtomicInteger

class ShieldEngineAndBridgeTest {

    @Before
    fun setUp() {
        ShieldDnsEngine.resetForTests()
    }

    @Test
    fun catalogHasExactSevenThemesThirtyEightServicesAndTenBlocklistsWithZeroFakeInitialStats() {
        assertEquals(7, ShieldCatalog.THEMES.size)
        assertEquals(
            listOf("midnight", "ocean", "forest", "sunset", "violet", "slate-light", "sand-light"),
            ShieldCatalog.THEMES.map { it.id }
        )
        assertEquals(8, ShieldCatalog.SERVICE_CATEGORIES.size)
        assertEquals(38, ShieldCatalog.defaultServices().size)
        assertEquals(10, ShieldCatalog.defaultBlocklists().size)

        val st = ShieldDnsEngine.state.value
        assertEquals(0L, st.totalQueries)
        assertEquals(0L, st.blockedQueries)
        assertEquals(0L, st.cachedQueries)
        assertEquals(0.0, st.avgLatencyMs, 0.001)
        assertTrue(st.logs.isEmpty())
    }

    @Test
    fun realWireFilteringEnforcesBlocklistsServicesCustomRulesPauseAndCache() {
        val upstreamCalls = AtomicInteger(0)
        ShieldDnsEngine.upstreamOverrideForTests = { reqWire ->
            upstreamCalls.incrementAndGet()
            val q = DnsCodec.parseDnsQuery(reqWire)!!
            DnsCodec.buildIpAnswerResponse(reqWire, q, byteArrayOf(93, 184.toByte(), 215.toByte(), 14), DnsCodec.TYPE_A)
        }

        // 1. Default blocklist blocks ads.doubleclick.net -> 0.0.0.0
        val adResp = ShieldDnsEngine.processDnsQueryWire(DnsCodec.buildQuery(101, "ads.doubleclick.net", DnsCodec.TYPE_A))
        assertEquals(listOf("0.0.0.0"), DnsCodec.extractAnswersSummary(adResp))
        assertEquals(0, upstreamCalls.get())
        assertEquals(1L, ShieldDnsEngine.state.value.blockedQueries)

        // 2. Service blocker blocks tiktok.com by default, then allows when toggled off
        val ttBlocked = ShieldDnsEngine.processDnsQueryWire(DnsCodec.buildQuery(102, "api.tiktok.com", DnsCodec.TYPE_A))
        assertEquals(listOf("0.0.0.0"), DnsCodec.extractAnswersSummary(ttBlocked))
        ShieldDnsEngine.setServiceBlocked("tiktok", false)
        val ttAllowed = ShieldDnsEngine.processDnsQueryWire(DnsCodec.buildQuery(103, "api.tiktok.com", DnsCodec.TYPE_A))
        assertEquals(listOf("93.184.215.14"), DnsCodec.extractAnswersSummary(ttAllowed))
        assertEquals(1, upstreamCalls.get())

        // 3. Second lookup hits local RAM LRU cache without calling upstream again and rewrites txid
        val ttCached = ShieldDnsEngine.processDnsQueryWire(DnsCodec.buildQuery(999, "api.tiktok.com", DnsCodec.TYPE_A))
        assertEquals(999, DnsCodec.parseDnsQuery(ttCached)!!.id)
        assertEquals(1, upstreamCalls.get())
        assertEquals(1L, ShieldDnsEngine.state.value.cachedQueries)

        // 4. Custom allowlist overrides blocklist
        ShieldDnsEngine.addCustomRule(isBlock = false, rawDomain = "ads.doubleclick.net")
        val adAllowed = ShieldDnsEngine.processDnsQueryWire(DnsCodec.buildQuery(104, "ads.doubleclick.net", DnsCodec.TYPE_A))
        assertEquals(listOf("93.184.215.14"), DnsCodec.extractAnswersSummary(adAllowed))

        // 5. Pause timer suspends filtering for blocked domains, resume restores blocking
        ShieldDnsEngine.addCustomRule(isBlock = true, rawDomain = "*.blocked-custom.example")
        ShieldDnsEngine.pauseProtection(10)
        val whilePaused = ShieldDnsEngine.processDnsQueryWire(DnsCodec.buildQuery(105, "sub.blocked-custom.example", DnsCodec.TYPE_A))
        assertEquals(listOf("93.184.215.14"), DnsCodec.extractAnswersSummary(whilePaused))

        ShieldDnsEngine.resumeProtection()
        val afterResume = ShieldDnsEngine.processDnsQueryWire(DnsCodec.buildQuery(106, "sub.blocked-custom.example", DnsCodec.TYPE_A))
        assertEquals(listOf("0.0.0.0"), DnsCodec.extractAnswersSummary(afterResume))
    }

    @Test
    fun safeSearchDeviceLimitsBedtimeRebindingGuardAndIpv6DisableWork() {
        // SafeSearch Google + YouTube Moderate
        ShieldDnsEngine.updateSafeSearch(master = true, google = true, youtube = true, youtubeLevel = "Moderate")
        val gResp = ShieldDnsEngine.processDnsQueryWire(DnsCodec.buildQuery(201, "www.google.com", DnsCodec.TYPE_A))
        assertEquals(listOf("forcesafesearch.google.com"), DnsCodec.extractAnswersSummary(gResp))
        val ytResp = ShieldDnsEngine.processDnsQueryWire(DnsCodec.buildQuery(202, "www.youtube.com", DnsCodec.TYPE_A))
        assertEquals(listOf("restrictmoderate.youtube.com"), DnsCodec.extractAnswersSummary(ytResp))

        // Bedtime schedule evaluation (overnight 22:00 -> 06:30)
        ShieldDnsEngine.updateDevice(id = "dev-local", bedtimeEnabled = true, bedtimeStart = "22:00", bedtimeEnd = "06:30")
        val nightCal = Calendar.getInstance().apply {
            set(Calendar.HOUR_OF_DAY, 23)
            set(Calendar.MINUTE, 15)
        }
        val dayCal = Calendar.getInstance().apply {
            set(Calendar.HOUR_OF_DAY, 14)
            set(Calendar.MINUTE, 0)
        }
        assertTrue(ShieldDnsEngine.evaluateDomain("example.com", "10.111.222.1", nightCal) is EvalDecision.Block)
        assertTrue(ShieldDnsEngine.evaluateDomain("example.com", "10.111.222.1", dayCal) is EvalDecision.Allow)
        ShieldDnsEngine.updateDevice(id = "dev-local", bedtimeEnabled = false, dailyLimit = 2)

        // Daily limit: 2 queries already recorded above -> next query exceeds dailyLimit=2
        val limitDec = ShieldDnsEngine.evaluateDomain("example.com", "10.111.222.1", dayCal)
        assertTrue(limitDec is EvalDecision.Block)
        assertEquals("device-daily-limit", (limitDec as EvalDecision.Block).reason)
        ShieldDnsEngine.updateDevice(id = "dev-local", dailyLimit = 0)

        // DNS Rebinding Guard blocks public domain resolving to 192.168.1.1
        ShieldDnsEngine.upstreamOverrideForTests = { reqWire ->
            val q = DnsCodec.parseDnsQuery(reqWire)!!
            DnsCodec.buildIpAnswerResponse(reqWire, q, byteArrayOf(192.toByte(), 168.toByte(), 1, 1), DnsCodec.TYPE_A)
        }
        val rebindResp = ShieldDnsEngine.processDnsQueryWire(DnsCodec.buildQuery(203, "rebind-attack.example", DnsCodec.TYPE_A))
        assertEquals(DnsCodec.RCODE_REFUSED, DnsCodec.extractRCode(rebindResp))
        assertEquals(1L, ShieldDnsEngine.state.value.threatsDetected)

        // IPv6 disabled returns NOERROR empty NODATA for AAAA
        ShieldDnsEngine.updateEngineSettings(ipv6Enabled = false)
        val aaaaResp = ShieldDnsEngine.processDnsQueryWire(DnsCodec.buildQuery(204, "example.com", DnsCodec.TYPE_AAAA))
        assertEquals(DnsCodec.RCODE_NOERROR, DnsCodec.extractRCode(aaaaResp))
        assertTrue(DnsCodec.extractAnswersSummary(aaaaResp).isEmpty())
    }

    @Test
    fun persistenceRoundTripAndApiBridgeEndpointsPreserveRealState() {
        ShieldDnsEngine.upstreamOverrideForTests = { reqWire ->
            val q = DnsCodec.parseDnsQuery(reqWire)!!
            DnsCodec.buildIpAnswerResponse(reqWire, q, byteArrayOf(1, 1, 1, 1), DnsCodec.TYPE_A)
        }

        // Mutate via AndroidApiBridge just as unified ui.html does
        AndroidApiBridge.handleRequest("POST", "/api/settings", """{"themeId":"forest","blockMode":"nxdomain"}""")
        AndroidApiBridge.handleRequest("POST", "/api/rules", """{"rule":"||custom-ad.example^"}""")
        AndroidApiBridge.handleRequest("POST", "/api/devices", """{"id":"dev-local","profile":"Strict","dailyLimit":5000}""")
        AndroidApiBridge.handleRequest("GET", "/resolve?name=custom-ad.example&type=A", "")
        AndroidApiBridge.handleRequest("GET", "/resolve?name=clean.example.org&type=A", "")

        val exported = ShieldDnsEngine.exportPersistedStateJson()
        ShieldDnsEngine.resetForTests()
        assertEquals("midnight", ShieldDnsEngine.state.value.themeId)
        assertEquals(0L, ShieldDnsEngine.state.value.totalQueries)

        ShieldDnsEngine.importPersistedStateJson(exported)
        val overview = JSONObject(AndroidApiBridge.handleRequest("GET", "/api/overview", ""))
        assertEquals("android", overview.getString("platform"))
        assertEquals(38, overview.getJSONArray("serviceCatalog").length())
        assertEquals(10, overview.getJSONArray("blocklists").length())
        assertEquals("forest", overview.getJSONObject("settings").getString("themeId"))
        assertEquals("nxdomain", overview.getString("blockMode"))
        assertEquals(2L, overview.getJSONObject("summary").getLong("totalQueries"))
        assertEquals(1L, overview.getJSONObject("summary").getLong("blockedQueries"))

        val logsResp = JSONObject(AndroidApiBridge.handleRequest("GET", "/api/querylog?status=blocked", ""))
        assertEquals(1, logsResp.getJSONArray("events").length())
        assertEquals("custom-ad.example", logsResp.getJSONArray("events").getJSONObject(0).getString("domain"))
        assertEquals("NXDOMAIN", logsResp.getJSONArray("events").getJSONObject(0).getString("rcode"))
    }
}
