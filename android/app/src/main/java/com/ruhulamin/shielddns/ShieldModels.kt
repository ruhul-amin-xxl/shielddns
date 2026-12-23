package com.ruhulamin.shielddns

data class ShieldThemePalette(
    val id: String,
    val name: String,
    val isDark: Boolean,
    val bgHex: String,
    val accentHex: String,
    val bgArgb: Int
)

enum class NavSection(val id: String, val title: String, val subtitle: String) {
    OVERVIEW("overview", "Overview", "Real-time VPN DNS filtering metrics, protection health, and analytics"),
    LOGS("logs", "Query Log", "Live stream of Android DNS lookups with instant block and allow controls"),
    BLOCKLISTS("blocklists", "Blocklists", "10 curated domain filter subscriptions plus custom list feeds"),
    SERVICES("services", "Services", "Granular one-switch controls across 38 platforms and bypass protocols"),
    RULES("rules", "Rules", "Custom block and allowlist domain rules taking precedence over lists"),
    DEVICES("devices", "Devices", "Device profiles, daily query limits, and scheduled bedtimes"),
    APPS("apps", "Apps", "Per-app VPN split-tunnel bypass via VpnService.addDisallowedApplication"),
    UPSTREAM("upstream", "Upstream", "Encrypted DoH and UDP resolvers, failover, and live latency benchmark"),
    SETTINGS("settings", "Settings", "SafeSearch enforcement, DNSSEC, LRU cache, IPv6, block styles, and themes")
}

data class ServiceItem(
    val id: String,
    val name: String,
    val category: String,
    val code: String,
    val domain: String,
    val domains: List<String>,
    val blocked: Boolean
)

data class BlocklistItem(
    val id: String,
    val name: String,
    val category: String,
    val desc: String,
    val url: String,
    val domains: Int,
    val updated: String,
    val enabled: Boolean,
    val custom: Boolean = false
)

data class CustomRuleItem(
    val domain: String,
    val added: String
)

data class DevicePolicyItem(
    val id: String,
    val name: String,
    val ip: String,
    val mac: String,
    val type: String,
    val online: Boolean,
    val queriesToday: Int,
    val blockedToday: Int,
    val profile: String, // "Off", "Standard", "Strict", "Kids"
    val dailyLimit: Int,
    val bedtimeEnabled: Boolean,
    val bedtimeStart: String,
    val bedtimeEnd: String
)

data class AppBypassItem(
    val id: String,
    val name: String,
    val pkg: String,
    val category: String,
    val bypass: Boolean,
    val custom: Boolean = false,
    val note: String = "Installed or configured split-tunnel app policy"
)

data class UpstreamPreset(
    val id: String,
    val name: String,
    val protocol: String, // "doh" or "udp"
    val endpoint: String,
    val port: Int = 53,
    val desc: String
)

data class QueryLogEntry(
    val id: Long,
    val time: String,
    val timestampIso: String = "",
    val domain: String,
    val device: String,
    val deviceIp: String,
    val qtype: String,
    val status: String, // "blocked", "allowed", "cached"
    val reason: String,
    val rcode: String = "NOERROR",
    val answers: List<String> = emptyList(),
    val latencyMs: Double
)

data class TimePoint(
    val label: String,
    val allowed: Int,
    val blocked: Int
)

data class SafeSearchConfig(
    val master: Boolean = true,
    val google: Boolean = true,
    val bing: Boolean = true,
    val duckduckgo: Boolean = true,
    val youtube: Boolean = false,
    val youtubeLevel: String = "Strict"
)

data class EngineSettingsConfig(
    val dnssec: Boolean = true,
    val ecs: Boolean = false,
    val cnameUncloaking: Boolean = true,
    val rebindingGuard: Boolean = true,
    val cacheEnabled: Boolean = true,
    val cacheSize: String = "128 MB",
    val queryLogging: Boolean = true,
    val logRetention: String = "7d",
    val ipv6Enabled: Boolean = true,
    val blockStyle: String = "null-ip" // "null-ip", "nxdomain", "block-page", "refused"
)

data class UpstreamStateConfig(
    val protocol: String = "doh", // "doh" or "udp"
    val selectedId: String = "cloudflare-doh",
    val customDohUrl: String = "",
    val customUdpIp: String = "",
    val customUdpPort: Int = 53,
    val fallbackEnabled: Boolean = true,
    val fallbackServer: String = "udp://9.9.9.9:53",
    val fallbackTimeoutMs: Int = 2500,
    val latencies: Map<String, Double> = emptyMap(),
    val fastestId: String = "",
    val testingLatency: Boolean = false
)

data class DashboardState(
    val themeId: String = "midnight",
    val vpnRunning: Boolean = false,
    val pauseActive: Boolean = false,
    val pauseEndsAtMs: Long = 0L,
    val pauseDurationMs: Long = 0L,
    val totalQueries: Long = 0L,
    val blockedQueries: Long = 0L,
    val allowedQueries: Long = 0L,
    val cachedQueries: Long = 0L,
    val threatsDetected: Long = 0L,
    val avgLatencyMs: Double = 0.0,
    val timeline: List<TimePoint> = emptyList(),
    val topBlocked: Map<String, Int> = emptyMap(),
    val logs: List<QueryLogEntry> = emptyList(),
    val blocklists: List<BlocklistItem> = emptyList(),
    val services: List<ServiceItem> = emptyList(),
    val blockRules: List<CustomRuleItem> = emptyList(),
    val allowRules: List<CustomRuleItem> = emptyList(),
    val devices: List<DevicePolicyItem> = emptyList(),
    val apps: List<AppBypassItem> = emptyList(),
    val upstream: UpstreamStateConfig = UpstreamStateConfig(),
    val safeSearch: SafeSearchConfig = SafeSearchConfig(),
    val settings: EngineSettingsConfig = EngineSettingsConfig()
)

object ShieldCatalog {
    // EXACTLY 7 switchable themes matching Web and Windows Go
    val THEMES: List<ShieldThemePalette> = listOf(
        ShieldThemePalette("midnight", "Midnight", true, "#0b111e", "#38bdf8", 0xFF0B111E.toInt()),
        ShieldThemePalette("ocean", "Ocean", true, "#07161d", "#2dd4bf", 0xFF07161D.toInt()),
        ShieldThemePalette("forest", "Forest", true, "#0b1510", "#34d399", 0xFF0B1510.toInt()),
        ShieldThemePalette("sunset", "Sunset", true, "#171014", "#fb923c", 0xFF171014.toInt()),
        ShieldThemePalette("violet", "Violet", true, "#121020", "#a78bfa", 0xFF121020.toInt()),
        ShieldThemePalette("slate-light", "Slate Light", false, "#f2f5f9", "#2563eb", 0xFFF2F5F9.toInt()),
        ShieldThemePalette("sand-light", "Sand Light", false, "#f5f1e9", "#0f766e", 0xFFF5F1E9.toInt())
    )

    fun themeById(id: String): ShieldThemePalette = THEMES.firstOrNull { it.id == id } ?: THEMES.first()

    val SERVICE_CATEGORIES = listOf(
        "Social", "Video & Music", "Messaging", "Gaming",
        "Shopping", "AI", "Adult & Gambling", "Privacy Bypass"
    )

    // EXACTLY 38 services across 8 categories (8+6+4+5+5+3+3+4 = 38)
    fun defaultServices(): List<ServiceItem> = listOf(
        // Social (8)
        ServiceItem("facebook", "Facebook", "Social", "FB", "facebook.com", listOf("facebook.com", "fb.com", "fbcdn.net", "fbsbx.com", "messenger.com", "meta.com"), false),
        ServiceItem("instagram", "Instagram", "Social", "IG", "instagram.com", listOf("instagram.com", "cdninstagram.com", "ig.me"), false),
        ServiceItem("tiktok", "TikTok", "Social", "TT", "tiktok.com", listOf("tiktok.com", "tiktokv.com", "tiktokcdn.com", "musical.ly", "byteoversea.com", "ibytedtos.com"), true),
        ServiceItem("x-twitter", "X (Twitter)", "Social", "X", "x.com", listOf("x.com", "twitter.com", "twimg.com", "t.co"), false),
        ServiceItem("snapchat", "Snapchat", "Social", "SC", "snapchat.com", listOf("snapchat.com", "sc-cdn.net", "snapkit.co"), false),
        ServiceItem("reddit", "Reddit", "Social", "RD", "reddit.com", listOf("reddit.com", "redd.it", "redditmedia.com", "redditstatic.com"), false),
        ServiceItem("pinterest", "Pinterest", "Social", "PN", "pinterest.com", listOf("pinterest.com", "pinimg.com", "pin.it"), false),
        ServiceItem("linkedin", "LinkedIn", "Social", "IN", "linkedin.com", listOf("linkedin.com", "licdn.com", "lnkd.in"), false),

        // Video & Music (6)
        ServiceItem("youtube", "YouTube", "Video & Music", "YT", "youtube.com", listOf("youtube.com", "youtu.be", "ytimg.com", "googlevideo.com", "youtube-nocookie.com"), false),
        ServiceItem("netflix", "Netflix", "Video & Music", "NF", "netflix.com", listOf("netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com"), false),
        ServiceItem("twitch", "Twitch", "Video & Music", "TW", "twitch.tv", listOf("twitch.tv", "ttvnw.net", "jtvnw.net"), false),
        ServiceItem("spotify", "Spotify", "Video & Music", "SP", "spotify.com", listOf("spotify.com", "scdn.co", "spotifycdn.com"), false),
        ServiceItem("hulu", "Hulu", "Video & Music", "HU", "hulu.com", listOf("hulu.com", "hulustream.com", "huluim.com"), false),
        ServiceItem("prime-video", "Prime Video", "Video & Music", "PV", "primevideo.com", listOf("primevideo.com", "aiv-cdn.net", "aiv-delivery.net"), false),

        // Messaging (4)
        ServiceItem("discord", "Discord", "Messaging", "DC", "discord.com", listOf("discord.com", "discord.gg", "discordapp.com", "discordapp.net"), false),
        ServiceItem("telegram", "Telegram", "Messaging", "TG", "telegram.org", listOf("telegram.org", "t.me", "telegram.me", "tdesktop.com"), false),
        ServiceItem("whatsapp", "WhatsApp", "Messaging", "WA", "whatsapp.com", listOf("whatsapp.com", "whatsapp.net", "wa.me"), false),
        ServiceItem("signal", "Signal", "Messaging", "SG", "signal.org", listOf("signal.org", "whispersystems.org"), false),

        // Gaming (5)
        ServiceItem("steam", "Steam", "Gaming", "ST", "steampowered.com", listOf("steampowered.com", "steamcommunity.com", "steamstatic.com"), false),
        ServiceItem("roblox", "Roblox", "Gaming", "RB", "roblox.com", listOf("roblox.com", "rbxcdn.com", "robloxlabs.com"), false),
        ServiceItem("fortnite-epic", "Fortnite / Epic", "Gaming", "FN", "epicgames.com", listOf("epicgames.com", "fortnite.com", "unrealengine.com"), false),
        ServiceItem("minecraft", "Minecraft", "Gaming", "MC", "minecraft.net", listOf("minecraft.net", "mojang.com", "minecraftservices.com"), false),
        ServiceItem("playstation", "PlayStation Network", "Gaming", "PS", "playstation.com", listOf("playstation.com", "playstation.net", "sonyentertainmentnetwork.com"), false),

        // Shopping (5)
        ServiceItem("amazon", "Amazon", "Shopping", "AZ", "amazon.com", listOf("amazon.com", "media-amazon.com", "ssl-images-amazon.com"), false),
        ServiceItem("ebay", "eBay", "Shopping", "EB", "ebay.com", listOf("ebay.com", "ebayimg.com", "ebaystatic.com"), false),
        ServiceItem("aliexpress", "AliExpress", "Shopping", "AE", "aliexpress.com", listOf("aliexpress.com", "alicdn.com"), false),
        ServiceItem("shein", "Shein", "Shopping", "SH", "shein.com", listOf("shein.com", "ltwebstatic.com"), false),
        ServiceItem("temu", "Temu", "Shopping", "TM", "temu.com", listOf("temu.com", "kwcdn.com", "pinduoduo.com"), true),

        // AI (3)
        ServiceItem("chatgpt", "ChatGPT", "AI", "AI", "chatgpt.com", listOf("chatgpt.com", "openai.com", "oaistatic.com"), false),
        ServiceItem("perplexity", "Perplexity AI", "AI", "PX", "perplexity.ai", listOf("perplexity.ai", "pplx.ai"), false),
        ServiceItem("midjourney", "Midjourney", "AI", "MJ", "midjourney.com", listOf("midjourney.com", "mj.run"), false),

        // Adult & Gambling (3)
        ServiceItem("adult-content", "Adult Content", "Adult & Gambling", "18", "adult-networks.filter", listOf("pornhub.com", "xvideos.com", "xnxx.com", "redtube.com", "youporn.com", "xhamster.com", "onlyfans.com"), true),
        ServiceItem("online-gambling", "Online Gambling", "Adult & Gambling", "GB", "betting-hosts.filter", listOf("bet365.com", "draftkings.com", "fanduel.com", "pokerstars.com", "888casino.com", "stake.com"), true),
        ServiceItem("dating-platforms", "Dating Apps", "Adult & Gambling", "DT", "dating-services.filter", listOf("tinder.com", "bumble.com", "hinge.co", "okcupid.com", "match.com"), false),

        // Privacy Bypass (4)
        ServiceItem("vpn-endpoints", "VPN Endpoints", "Privacy Bypass", "VP", "vpn-gateways.filter", listOf("nordvpn.com", "expressvpn.com", "surfshark.com", "protonvpn.com", "mullvad.net"), false),
        ServiceItem("web-proxies", "Web Proxies", "Privacy Bypass", "PR", "proxy-relays.filter", listOf("hide.me", "proxysite.com", "croxyproxy.com", "kproxy.com"), true),
        ServiceItem("tor-network", "Tor Network", "Privacy Bypass", "TR", "torproject.org", listOf("torproject.org", "tor2web.org", "onion.ly"), true),
        ServiceItem("torrent-p2p", "Torrent & P2P", "Privacy Bypass", "P2", "bittorrent-p2p.filter", listOf("thepiratebay.org", "1337x.to", "rarbg.to", "nyaa.si", "bittorrent.com"), false)
    )

    // EXACTLY 10 curated blocklists matching Web and Windows Go
    fun defaultBlocklists(): List<BlocklistItem> = listOf(
        BlocklistItem("bl-ads", "ShieldDNS Core Ads & Adware", "Ads", "Blocks banner networks, pop-unders, video pre-roll ad servers, and mobile SDK ads.", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt", 142850, "Auto-sync (12h)", true),
        BlocklistItem("bl-trackers", "Cross-Site Trackers & Telemetry", "Trackers", "Stops behavioral fingerprinting, session replay beacons, and OS analytics.", "https://big.oisd.nl/domainswild", 98420, "Auto-sync (12h)", true),
        BlocklistItem("bl-malware", "Malware & Ransomware Hosts", "Malware", "Blocks known command-and-control servers, exploit kits, and payload droppers.", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", 64310, "Auto-sync (12h)", true),
        BlocklistItem("bl-phishing", "Phishing & Credential Fraud", "Phishing", "Protects against lookalike banking domains and fake login portals.", "https://phishing.army/download/phishing_army_blocklist.txt", 51900, "Auto-sync (12h)", true),
        BlocklistItem("bl-crypto", "Cryptojacking & Mining Pools", "Crypto-Mining", "Prevents browser-based coin miners and unauthorized stratum pool connections.", "https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/hosts.txt", 19480, "Auto-sync (12h)", true),
        BlocklistItem("bl-iot", "Smart TV & IoT Telemetry", "Trackers", "Silences automatic content recognition (ACR) beacons on smart TVs and appliances.", "https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/SmartTV.txt", 16920, "Auto-sync (12h)", true),
        BlocklistItem("bl-adult", "Adult & Explicit Domains", "Adult", "Comprehensive blocklist covering explicit content hosts and adult networks.", "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts", 185600, "On demand", false),
        BlocklistItem("bl-gambling", "Gambling & Sportsbooks", "Gambling", "Blocks online casinos, betting exchanges, and unregulated lottery portals.", "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling-only/hosts", 34250, "On demand", false),
        BlocklistItem("bl-social", "Social Widgets & Like Pixels", "Social", "Removes embedded social comment trackers and cross-site share widgets.", "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/social-only/hosts", 28740, "On demand", false),
        BlocklistItem("bl-scam", "Newly Registered Threat Domains", "Threat Intel", "Filters disposable spam, malware distribution hosts, and high-risk domains.", "https://urlhaus.abuse.ch/downloads/hostfile/", 43150, "Auto-sync (12h)", true)
    )

    val LIST_SEED_DOMAINS: Map<String, List<String>> = mapOf(
        "bl-ads" to listOf("doubleclick.net", "googlesyndication.com", "googleadservices.com", "adservice.google.com", "adnxs.com", "adsrvr.org", "amazon-adsystem.com", "taboola.com", "outbrain.com", "criteo.com", "pubmatic.com", "rubiconproject.com", "moatads.com", "unityads.unity3d.com", "applovin.com", "vungle.com", "inmobi.com", "adsystem-cloud.net"),
        "bl-trackers" to listOf("google-analytics.com", "googletagmanager.com", "scorecardresearch.com", "quantserve.com", "mixpanel.com", "segment.io", "amplitude.com", "hotjar.com", "fullstory.com", "branch.io", "appsflyer.com", "adjust.com", "flurry.com", "app-measurement.com", "crashlytics.com", "adsafeprotected.com", "analytics-edge.io"),
        "bl-malware" to listOf("malicious-payload.biz", "ransom-c2-drop.net", "trojan-gate.org", "exploit-kit-host.info"),
        "bl-phishing" to listOf("verify-login-security-alert.top", "secure-account-recovery-check.xyz", "auth-credential-update.click"),
        "bl-crypto" to listOf("coinhive.com", "cryptoloot.pro", "cryptopool-ws.org", "minero.cc", "webminepool.com"),
        "bl-iot" to listOf("samsungcloudsolution.com", "lcprd1.samsungcloudsolution.net", "lgsmartad.com", "smarttv-metrics.net", "vortex.data.microsoft.com", "watson.telemetry.microsoft.com"),
        "bl-adult" to listOf("pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com", "redtube.com"),
        "bl-gambling" to listOf("bet365.com", "draftkings.com", "fanduel.com", "pokerstars.com", "888casino.com", "stake.com"),
        "bl-social" to listOf("pixel.facebook.com", "an.facebook.com", "ads.tiktok.com", "analytics.tiktok.com", "ads.linkedin.com", "ads.pinterest.com"),
        "bl-scam" to listOf("promo-prize-claim.xyz", "popads.net", "popcash.net", "propellerads.com", "adcash.com")
    )

    fun defaultDevices(): List<DevicePolicyItem> = listOf(
        DevicePolicyItem("dev-local", "This Android Device", "10.111.222.1", "VPN-TUN0", "phone", true, 0, 0, "Standard", 0, false, "23:00", "06:30"),
        DevicePolicyItem("dev-2", "Workstation Pro", "192.168.1.101", "A4:83:E7:2B:91:04", "desktop", true, 0, 0, "Standard", 0, false, "23:30", "06:30"),
        DevicePolicyItem("dev-3", "Living Room 4K TV", "192.168.1.104", "70:56:81:9E:30:11", "tv", true, 0, 0, "Strict", 25000, true, "00:00", "06:00"),
        DevicePolicyItem("dev-4", "Learning Tablet", "192.168.1.105", "D8:BB:2C:74:05:E9", "tablet", true, 0, 0, "Kids", 15000, true, "20:30", "07:00"),
        DevicePolicyItem("dev-5", "Media Game Console", "192.168.1.106", "58:CB:52:1A:67:F3", "console", false, 0, 0, "Standard", 20000, true, "22:30", "07:00"),
        DevicePolicyItem("dev-6", "Home Storage NAS", "192.168.1.107", "00:11:32:AD:84:C0", "server", true, 0, 0, "Off", 0, false, "00:00", "05:00")
    )

    fun defaultApps(): List<AppBypassItem> = listOf(
        AppBypassItem("app-1", "National Banking Suite", "com.bank.secureclient", "Banking", true, false, "Prevents strict TLS certificate pinning failures"),
        AppBypassItem("app-2", "VaultPay Mobile Wallet", "com.vaultpay.wallet", "Banking", true, false, "Direct payment gateway DNS resolution"),
        AppBypassItem("app-3", "Corporate WireGuard VPN", "com.wireguard.android", "Work & VPN", true, false, "Excludes corporate VPN tunnel via addDisallowedApplication"),
        AppBypassItem("app-4", "Enterprise SSO Authenticator", "com.sso.authagent", "Work & VPN", false, false, "Zero-trust identity token verification service"),
        AppBypassItem("app-5", "Android Auto", "com.google.android.projection.gearhead", "System", true, false, "Keeps wireless vehicle projection bypass active"),
        AppBypassItem("app-6", "Chrome Browser", "com.android.chrome", "Browsers", false, false, "Primary mobile browser protected by ShieldDNS"),
        AppBypassItem("app-7", "Firefox Browser", "org.mozilla.firefox", "Browsers", false, false, "Secondary browser obeying VPN DNS rules"),
        AppBypassItem("app-8", "Cinema 4K Stream Player", "tv.cinema.streamapp", "Streaming", false, false, "DRM license check & CDN manifest lookups"),
        AppBypassItem("app-9", "Lossless Hi-Fi Audio", "audio.hifi.mobile", "Streaming", false, false, "FLAC media streaming endpoints"),
        AppBypassItem("app-10", "Anti-Cheat Game Launcher", "gg.anticheat.guard", "Gaming", true, false, "Whitelisted so multiplayer heartbeat checks never drop"),
        AppBypassItem("app-11", "Cloud Game Streamer", "gg.cloudplay.client", "Gaming", false, false, "WebRTC stun/turn discovery lookups"),
        AppBypassItem("app-12", "System Carrier Services", "com.google.android.ims", "System", true, false, "Preserves VoLTE / RCS carrier DNS routing")
    )

    val DOH_PRESETS = listOf(
        UpstreamPreset("cloudflare-doh", "Cloudflare DNS", "doh", "https://cloudflare-dns.com/dns-query", 443, "Global anycast network with DNSSEC & privacy-first logging"),
        UpstreamPreset("quad9-doh", "Quad9 Security", "doh", "https://dns.quad9.net/dns-query", 443, "Swiss non-profit resolver with built-in threat intelligence"),
        UpstreamPreset("google-doh", "Google Public DNS", "doh", "https://dns.google/dns-query", 443, "High-availability global resolver supporting ECS & DNSSEC"),
        UpstreamPreset("adguard-doh", "AdGuard DNS", "doh", "https://dns.adguard-dns.com/dns-query", 443, "Encrypted resolver with built-in privacy protections")
    )

    val UDP_PRESETS = listOf(
        UpstreamPreset("adguard-udp", "AdGuard UDP", "udp", "94.140.14.14", 53, "Default ad-blocking UDP resolver (94.140.14.14)"),
        UpstreamPreset("cloudflare-udp", "Cloudflare UDP", "udp", "1.1.1.1", 53, "Ultra-low latency plain UDP (1.1.1.1)"),
        UpstreamPreset("quad9-udp", "Quad9 Security UDP", "udp", "9.9.9.9", 53, "Malware-blocking anycast UDP (9.9.9.9)"),
        UpstreamPreset("google-udp", "Google Public UDP", "udp", "8.8.8.8", 53, "Standard high-uptime IPv4 resolver (8.8.8.8)")
    )
}
