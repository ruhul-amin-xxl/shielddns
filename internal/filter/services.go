package filter

// ServiceDefinition describes a one-click blockable internet service.
type ServiceDefinition struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Category      string   `json:"category"`
	Code          string   `json:"code"`
	PrimaryDomain string   `json:"domain"`
	Domains       []string `json:"domains"`
}

// ServiceCatalog contains the 38 canonical one-click service blockers across 8 categories,
// shared across the Web, Windows Go, and Android ShieldDNS clients.
var ServiceCatalog = []ServiceDefinition{
	// 1. Social (8)
	{
		ID: "facebook", Name: "Facebook", Category: "Social", Code: "FB", PrimaryDomain: "facebook.com",
		Domains: []string{"facebook.com", "fb.com", "fbcdn.net", "fbsbx.com", "messenger.com", "meta.com"},
	},
	{
		ID: "instagram", Name: "Instagram", Category: "Social", Code: "IG", PrimaryDomain: "instagram.com",
		Domains: []string{"instagram.com", "cdninstagram.com", "ig.me"},
	},
	{
		ID: "tiktok", Name: "TikTok", Category: "Social", Code: "TT", PrimaryDomain: "tiktok.com",
		Domains: []string{"tiktok.com", "tiktokv.com", "tiktokcdn.com", "musical.ly", "byteoversea.com", "ibytedtos.com"},
	},
	{
		ID: "x-twitter", Name: "X (Twitter)", Category: "Social", Code: "X", PrimaryDomain: "x.com",
		Domains: []string{"x.com", "twitter.com", "twimg.com", "t.co"},
	},
	{
		ID: "snapchat", Name: "Snapchat", Category: "Social", Code: "SC", PrimaryDomain: "snapchat.com",
		Domains: []string{"snapchat.com", "sc-cdn.net", "snapkit.co", "snap-dev.net"},
	},
	{
		ID: "reddit", Name: "Reddit", Category: "Social", Code: "RD", PrimaryDomain: "reddit.com",
		Domains: []string{"reddit.com", "redd.it", "redditmedia.com", "redditstatic.com"},
	},
	{
		ID: "pinterest", Name: "Pinterest", Category: "Social", Code: "PN", PrimaryDomain: "pinterest.com",
		Domains: []string{"pinterest.com", "pinimg.com", "pin.it"},
	},
	{
		ID: "linkedin", Name: "LinkedIn", Category: "Social", Code: "IN", PrimaryDomain: "linkedin.com",
		Domains: []string{"linkedin.com", "licdn.com", "lnkd.in"},
	},

	// 2. Video & Music (6)
	{
		ID: "youtube", Name: "YouTube", Category: "Video & Music", Code: "YT", PrimaryDomain: "youtube.com",
		Domains: []string{"youtube.com", "youtu.be", "ytimg.com", "googlevideo.com", "youtube-nocookie.com"},
	},
	{
		ID: "netflix", Name: "Netflix", Category: "Video & Music", Code: "NF", PrimaryDomain: "netflix.com",
		Domains: []string{"netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net"},
	},
	{
		ID: "twitch", Name: "Twitch", Category: "Video & Music", Code: "TW", PrimaryDomain: "twitch.tv",
		Domains: []string{"twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net"},
	},
	{
		ID: "spotify", Name: "Spotify", Category: "Video & Music", Code: "SP", PrimaryDomain: "spotify.com",
		Domains: []string{"spotify.com", "scdn.co", "spotifycdn.com", "pscdn.co"},
	},
	{
		ID: "hulu", Name: "Hulu", Category: "Video & Music", Code: "HU", PrimaryDomain: "hulu.com",
		Domains: []string{"hulu.com", "hulustream.com", "huluim.com"},
	},
	{
		ID: "prime-video", Name: "Prime Video", Category: "Video & Music", Code: "PV", PrimaryDomain: "primevideo.com",
		Domains: []string{"primevideo.com", "aiv-cdn.net", "aiv-delivery.net", "atv-ps.amazon.com"},
	},

	// 3. Messaging (4)
	{
		ID: "discord", Name: "Discord", Category: "Messaging", Code: "DC", PrimaryDomain: "discord.com",
		Domains: []string{"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media"},
	},
	{
		ID: "telegram", Name: "Telegram", Category: "Messaging", Code: "TG", PrimaryDomain: "telegram.org",
		Domains: []string{"telegram.org", "t.me", "telegram.me", "tdesktop.com", "telesco.pe"},
	},
	{
		ID: "whatsapp", Name: "WhatsApp", Category: "Messaging", Code: "WA", PrimaryDomain: "whatsapp.com",
		Domains: []string{"whatsapp.com", "whatsapp.net", "wa.me"},
	},
	{
		ID: "signal", Name: "Signal", Category: "Messaging", Code: "SG", PrimaryDomain: "signal.org",
		Domains: []string{"signal.org", "whispersystems.org"},
	},

	// 4. Gaming (5)
	{
		ID: "steam", Name: "Steam", Category: "Gaming", Code: "ST", PrimaryDomain: "steampowered.com",
		Domains: []string{"steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com", "valve.net"},
	},
	{
		ID: "roblox", Name: "Roblox", Category: "Gaming", Code: "RB", PrimaryDomain: "roblox.com",
		Domains: []string{"roblox.com", "rbxcdn.com", "robloxlabs.com"},
	},
	{
		ID: "fortnite-epic", Name: "Fortnite / Epic", Category: "Gaming", Code: "FN", PrimaryDomain: "epicgames.com",
		Domains: []string{"epicgames.com", "fortnite.com", "unrealengine.com", "ol.epicgames.com"},
	},
	{
		ID: "minecraft", Name: "Minecraft", Category: "Gaming", Code: "MC", PrimaryDomain: "minecraft.net",
		Domains: []string{"minecraft.net", "mojang.com", "minecraftservices.com"},
	},
	{
		ID: "playstation", Name: "PlayStation Network", Category: "Gaming", Code: "PS", PrimaryDomain: "playstation.com",
		Domains: []string{"playstation.com", "playstation.net", "sonyentertainmentnetwork.com"},
	},

	// 5. Shopping (5)
	{
		ID: "amazon", Name: "Amazon", Category: "Shopping", Code: "AZ", PrimaryDomain: "amazon.com",
		Domains: []string{"amazon.com", "media-amazon.com", "ssl-images-amazon.com", "amzn.to"},
	},
	{
		ID: "ebay", Name: "eBay", Category: "Shopping", Code: "EB", PrimaryDomain: "ebay.com",
		Domains: []string{"ebay.com", "ebayimg.com", "ebaystatic.com"},
	},
	{
		ID: "aliexpress", Name: "AliExpress", Category: "Shopping", Code: "AE", PrimaryDomain: "aliexpress.com",
		Domains: []string{"aliexpress.com", "aliexpress-media.com", "alicdn.com"},
	},
	{
		ID: "shein", Name: "Shein", Category: "Shopping", Code: "SH", PrimaryDomain: "shein.com",
		Domains: []string{"shein.com", "ltwebstatic.com", "sheincorp.cn"},
	},
	{
		ID: "temu", Name: "Temu", Category: "Shopping", Code: "TM", PrimaryDomain: "temu.com",
		Domains: []string{"temu.com", "kwcdn.com", "pinduoduo.com"},
	},

	// 6. AI (3)
	{
		ID: "chatgpt", Name: "ChatGPT", Category: "AI", Code: "AI", PrimaryDomain: "chatgpt.com",
		Domains: []string{"chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com"},
	},
	{
		ID: "perplexity", Name: "Perplexity AI", Category: "AI", Code: "PX", PrimaryDomain: "perplexity.ai",
		Domains: []string{"perplexity.ai", "pplx.ai"},
	},
	{
		ID: "midjourney", Name: "Midjourney", Category: "AI", Code: "MJ", PrimaryDomain: "midjourney.com",
		Domains: []string{"midjourney.com", "mj.run"},
	},

	// 7. Adult & Gambling (3)
	{
		ID: "adult-content", Name: "Adult Content", Category: "Adult & Gambling", Code: "18", PrimaryDomain: "adult-networks.filter",
		Domains: []string{"pornhub.com", "xvideos.com", "xnxx.com", "redtube.com", "youporn.com", "xhamster.com", "onlyfans.com", "chaturbate.com"},
	},
	{
		ID: "online-gambling", Name: "Online Gambling", Category: "Adult & Gambling", Code: "GB", PrimaryDomain: "betting-hosts.filter",
		Domains: []string{"bet365.com", "draftkings.com", "fanduel.com", "pokerstars.com", "888casino.com", "stake.com", "betway.com", "bwin.com"},
	},
	{
		ID: "dating-platforms", Name: "Dating Apps", Category: "Adult & Gambling", Code: "DT", PrimaryDomain: "dating-services.filter",
		Domains: []string{"tinder.com", "bumble.com", "hinge.co", "okcupid.com", "match.com", "badoo.com", "gotinder.com"},
	},

	// 8. Privacy Bypass (4)
	{
		ID: "vpn-endpoints", Name: "VPN Endpoints", Category: "Privacy Bypass", Code: "VP", PrimaryDomain: "vpn-gateways.filter",
		Domains: []string{"nordvpn.com", "expressvpn.com", "surfshark.com", "protonvpn.com", "mullvad.net", "pia-servers.net", "cyberghostvpn.com"},
	},
	{
		ID: "web-proxies", Name: "Web Proxies", Category: "Privacy Bypass", Code: "PR", PrimaryDomain: "proxy-relays.filter",
		Domains: []string{"hide.me", "proxysite.com", "croxyproxy.com", "kproxy.com", "hidester.com", "whoer.net"},
	},
	{
		ID: "tor-network", Name: "Tor Network", Category: "Privacy Bypass", Code: "TR", PrimaryDomain: "torproject.org",
		Domains: []string{"torproject.org", "tor2web.org", "onion.ly", "onion.ws", "onion.pet"},
	},
	{
		ID: "torrent-p2p", Name: "Torrent & P2P", Category: "Privacy Bypass", Code: "P2", PrimaryDomain: "bittorrent-p2p.filter",
		Domains: []string{"thepiratebay.org", "1337x.to", "rarbg.to", "nyaa.si", "yts.mx", "bittorrent.com", "utorrent.com", "opentrackr.org"},
	},
}

// LegacyServiceAliases preserves backwards compatibility with v0.1–v2.0 shielddns.json service IDs.
var LegacyServiceAliases = map[string][]string{
	"twitter":   {"x.com", "twitter.com", "twimg.com", "t.co"},
	"gambling":  {"bet365.com", "draftkings.com", "fanduel.com", "pokerstars.com", "888casino.com", "stake.com"},
	"gaming":    {"steampowered.com", "steamcommunity.com", "epicgames.com", "roblox.com", "rbxcdn.com", "ea.com", "battle.net"},
	"telemetry": {"telemetry.microsoft.com", "vortex.data.microsoft.com", "watson.telemetry.microsoft.com", "metrics.icloud.com", "xp.apple.com", "samsungcloudsolution.com", "lgsmartad.com", "roku.com"},
}

// SafeSearchTargets maps search engine domains to their default SafeSearch enforcement CNAME targets.
var SafeSearchTargets = map[string]string{
	"google.com":         "forcesafesearch.google.com",
	"www.google.com":     "forcesafesearch.google.com",
	"bing.com":           "strict.bing.com",
	"www.bing.com":       "strict.bing.com",
	"duckduckgo.com":     "safe.duckduckgo.com",
	"www.duckduckgo.com": "safe.duckduckgo.com",
	"youtube.com":        "restrict.youtube.com",
	"www.youtube.com":    "restrict.youtube.com",
	"m.youtube.com":      "restrict.youtube.com",
	"pixabay.com":        "safesearch.pixabay.com",
	"www.pixabay.com":    "safesearch.pixabay.com",
}

// SafeSearchEngineByDomain maps search domains to their logical SafeSearch engine toggle key.
var SafeSearchEngineByDomain = map[string]string{
	"google.com":         "google",
	"www.google.com":     "google",
	"bing.com":           "bing",
	"www.bing.com":       "bing",
	"duckduckgo.com":     "duckduckgo",
	"www.duckduckgo.com": "duckduckgo",
	"youtube.com":        "youtube",
	"www.youtube.com":    "youtube",
	"m.youtube.com":      "youtube",
	"pixabay.com":        "google",
	"www.pixabay.com":    "google",
}

// CuratedListFallbackRules provides built-in offline seed rules per named blocklist ID so toggling
// any of the 10 curated lists takes immediate effect even before remote downloads complete.
var CuratedListFallbackRules = map[string]string{
	"bl-ads":      "||doubleclick.net^\n||googlesyndication.com^\n||googleadservices.com^\n||adnxs.com^\n||taboola.com^\n||outbrain.com^\n||criteo.com^\n||pubmatic.com^\n||rubiconproject.com^\n||adsystem-cloud.net^\n",
	"bl-trackers": "||google-analytics.com^\n||googletagmanager.com^\n||mixpanel.com^\n||segment.io^\n||amplitude.com^\n||hotjar.com^\n||fullstory.com^\n||appsflyer.com^\n||adjust.com^\n||app-measurement.com^\n||adsafeprotected.com^\n",
	"bl-malware":  "||malicious-payload.biz^\n||ransom-c2-drop.net^\n||trojan-gate.org^\n||exploit-kit-host.info^\n",
	"bl-phishing": "||verify-login-security-alert.top^\n||secure-account-recovery-check.xyz^\n||auth-credential-update.click^\n",
	"bl-crypto":   "||coinhive.com^\n||cryptoloot.pro^\n||cryptopool-ws.org^\n||minero.cc^\n||webminepool.com^\n",
	"bl-iot":      "||samsungcloudsolution.com^\n||lcprd1.samsungcloudsolution.net^\n||lgsmartad.com^\n||smarttv-metrics.net^\n||acr-events.smarttv-metrics.net^\n",
	"bl-adult":    "||pornhub.com^\n||xvideos.com^\n||xnxx.com^\n||xhamster.com^\n||redtube.com^\n",
	"bl-gambling": "||bet365.com^\n||draftkings.com^\n||fanduel.com^\n||pokerstars.com^\n||888casino.com^\n||stake.com^\n",
	"bl-social":   "||pixel.facebook.com^\n||an.facebook.com^\n||ads.tiktok.com^\n||analytics.tiktok.com^\n||ads.linkedin.com^\n||ads.pinterest.com^\n",
	"bl-scam":     "||promo-prize-claim.xyz^\n||free-giftcard-winner.top^\n||tech-support-warning.live^\n",
}

// BuiltInStarterRules provides immediate out-of-the-box protection against major ad networks,
// cross-site trackers, analytics beacons, and telemetry endpoints even without remote downloads.
const BuiltInStarterRules = `
# ShieldDNS Built-In Privacy, Ad & Tracker Shield
||doubleclick.net^
||googlesyndication.com^
||googleadservices.com^
||google-analytics.com^
||googletagmanager.com^
||adservice.google.com^
||pagead2.googlesyndication.com^
||ads.youtube.com^
||ads.yahoo.com^
||advertising.com^
||adnxs.com^
||adsrvr.org^
||amazon-adsystem.com^
||taboola.com^
||outbrain.com^
||criteo.com^
||criteo.net^
||pubmatic.com^
||rubiconproject.com^
||openx.net^
||casalemedia.com^
||moatads.com^
||scorecardresearch.com^
||quantserve.com^
||mixpanel.com^
||segment.io^
||amplitude.com^
||hotjar.com^
||fullstory.com^
||mouseflow.com^
||crazyegg.com^
||branch.io^
||appsflyer.com^
||adjust.com^
||flurry.com^
||chartboost.com^
||unityads.unity3d.com^
||applovin.com^
||vungle.com^
||inmobi.com^
||mopub.com^
||pixel.facebook.com^
||an.facebook.com^
||ads.tiktok.com^
||analytics.tiktok.com^
||ads.twitter.com^
||analytics.twitter.com^
||ads.linkedin.com^
||px.ads.linkedin.com^
||ads.pinterest.com^
||ads.reddit.com^
||events.redditmedia.com^
||bat.bing.com^
||telemetry.mozilla.org^
||incoming.telemetry.mozilla.org^
||vortex.data.microsoft.com^
||settings-win.data.microsoft.com^
||watson.telemetry.microsoft.com^
||data.microsoft.com^
||app-measurement.com^
||crashlytics.com^
||sentry.io^
||bugsnag.com^
||newrelic.com^
||nr-data.net^
||omtrdc.net^
||demdex.net^
||krxd.net^
||bluekai.com^
||exelator.com^
||mathtag.com^
||media.net^
||revcontent.com^
||mgid.com^
||zedo.com^
||popads.net^
||popcash.net^
||propellerads.com^
||adcash.com^
||coinhive.com^
||cryptoloot.pro^
# Known third-party DoH endpoints: resolving these is how browsers/apps find
# a DNS-over-HTTPS server to bypass local filtering. ShieldDNS's own
# upstreams (cloudflare-dns.com, dns.quad9.net) are intentionally not listed.
||dns.google^
||mozilla.cloudflare-dns.com^
||doh.opendns.com^
||dns.adguard-dns.com^
||doh.cleanbrowsing.org^
`
