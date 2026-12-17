package filter

// ServiceDefinition describes a one-click blockable internet service.
type ServiceDefinition struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Category string   `json:"category"`
	Domains  []string `json:"domains"`
}

// ServiceCatalog contains built-in one-click service blockers.
var ServiceCatalog = []ServiceDefinition{
	{
		ID: "tiktok", Name: "TikTok", Category: "Social",
		Domains: []string{"tiktok.com", "tiktokv.com", "tiktokcdn.com", "musical.ly", "byteoversea.com", "ibytedtos.com"},
	},
	{
		ID: "facebook", Name: "Facebook / Meta", Category: "Social",
		Domains: []string{"facebook.com", "fb.com", "fbcdn.net", "fbsbx.com", "messenger.com", "meta.com"},
	},
	{
		ID: "instagram", Name: "Instagram", Category: "Social",
		Domains: []string{"instagram.com", "cdninstagram.com", "ig.me"},
	},
	{
		ID: "twitter", Name: "X / Twitter", Category: "Social",
		Domains: []string{"twitter.com", "x.com", "twimg.com", "t.co"},
	},
	{
		ID: "reddit", Name: "Reddit", Category: "Social",
		Domains: []string{"reddit.com", "redd.it", "redditmedia.com", "redditstatic.com"},
	},
	{
		ID: "youtube", Name: "YouTube", Category: "Video",
		Domains: []string{"youtube.com", "youtu.be", "ytimg.com", "googlevideo.com", "youtube-nocookie.com"},
	},
	{
		ID: "twitch", Name: "Twitch", Category: "Video",
		Domains: []string{"twitch.tv", "ttvnw.net", "jtvnw.net"},
	},
	{
		ID: "netflix", Name: "Netflix", Category: "Video",
		Domains: []string{"netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com"},
	},
	{
		ID: "discord", Name: "Discord", Category: "Chat",
		Domains: []string{"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media"},
	},
	{
		ID: "gaming", Name: "Gaming Platforms", Category: "Gaming",
		Domains: []string{"steampowered.com", "steamcommunity.com", "epicgames.com", "roblox.com", "rbxcdn.com", "ea.com", "battle.net"},
	},
	{
		ID: "gambling", Name: "Gambling & Betting", Category: "Safety",
		Domains: []string{"bet365.com", "draftkings.com", "fanduel.com", "pokerstars.com", "888casino.com", "stake.com"},
	},
	{
		ID: "telemetry", Name: "OS & Smart-TV Telemetry", Category: "Privacy",
		Domains: []string{
			"telemetry.microsoft.com", "vortex.data.microsoft.com", "watson.telemetry.microsoft.com",
			"metrics.icloud.com", "xp.apple.com", "log-ingestion.tiktokv.com",
			"samsungcloudsolution.com", "lcprd1.samsungcloudsolution.net", "lgsmartad.com", "roku.com",
		},
	},
}

// SafeSearchTargets maps search engine domains to their SafeSearch enforcement CNAME/IP targets.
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
