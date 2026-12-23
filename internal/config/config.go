package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// DefaultConfigFile is the default configuration file path.
const DefaultConfigFile = "shielddns.json"

// RewriteRule maps an exact or wildcard domain to an answer (IP, CNAME, or TXT).
type RewriteRule struct {
	Domain string `json:"domain"`
	Type   string `json:"type,omitempty"` // A, AAAA, CNAME, TXT (auto-detected if empty)
	Answer string `json:"answer"`
	TTL    uint32 `json:"ttl,omitempty"`
}

// BlocklistSource describes a local file or remote HTTP(S) blocklist feed.
type BlocklistSource struct {
	ID          string `json:"id,omitempty"`
	Name        string `json:"name"`
	Category    string `json:"category,omitempty"`
	Description string `json:"description,omitempty"`
	URL         string `json:"url,omitempty"`
	File        string `json:"file,omitempty"`
	Enabled     bool   `json:"enabled"`
	Custom      bool   `json:"custom,omitempty"`
	Domains     int    `json:"domains,omitempty"`
	Updated     string `json:"updated,omitempty"`
}

// ScheduleRule blocks listed services during a daily HH:MM–HH:MM window.
type ScheduleRule struct {
	Name     string   `json:"name"`
	Start    string   `json:"start"` // "22:00"
	End      string   `json:"end"`   // "07:00"
	Services []string `json:"services"`
	Enabled  bool     `json:"enabled"`
}

// ClientProfile applies per-IP or per-CIDR device policies and overrides.
type ClientProfile struct {
	ID              string         `json:"id,omitempty"`
	Name            string         `json:"name"`
	CIDRs           []string       `json:"cidrs"` // IP or CIDR e.g. "192.168.1.50" or "192.168.1.0/24"
	MAC             string         `json:"mac,omitempty"`
	Type            string         `json:"type,omitempty"`    // desktop, laptop, phone, tv, tablet, console, server, iot
	Online          *bool          `json:"online,omitempty"`  // nil defaults to true
	Profile         string         `json:"profile,omitempty"` // "Off", "Standard", "Strict", "Kids"
	DailyLimit      int            `json:"dailyLimit,omitempty"`
	SafeSearch      bool           `json:"safeSearch,omitempty"`
	BlockedServices []string       `json:"blockedServices,omitempty"`
	Schedules       []ScheduleRule `json:"schedules,omitempty"`
	BypassBlocking  bool           `json:"bypassBlocking,omitempty"`
	RateLimitQPS    int            `json:"rateLimitQps,omitempty"`
}

// AppBypass configures split-DNS filtering bypass for an application and its associated domains.
type AppBypass struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Package  string   `json:"pkg"`
	Category string   `json:"category"`
	Bypass   bool     `json:"bypass"`
	Custom   bool     `json:"custom,omitempty"`
	Note     string   `json:"note,omitempty"`
	Domains  []string `json:"domains,omitempty"`
}

// SecurityConfig controls advanced threat shields and SafeSearch enforcement.
type SecurityConfig struct {
	CNAMEUncloaking   bool            `json:"cnameUncloaking"`
	RebindingGuard    bool            `json:"rebindingGuard"`
	RebindingExempt   []string        `json:"rebindingExempt,omitempty"`
	ThreatDetector    string          `json:"threatDetector"` // "off", "alert", "block"
	EntropyThreshold  float64         `json:"entropyThreshold"`
	MaxSubdomainDepth int             `json:"maxSubdomainDepth"`
	MaxLabelLength    int             `json:"maxLabelLength"`
	SafeSearch        bool            `json:"safeSearch"`
	SafeSearchEngines map[string]bool `json:"safeSearchEngines,omitempty"`
	YouTubeMode       string          `json:"youtubeMode,omitempty"` // "Strict", "Moderate"
	EnableDNSSEC      bool            `json:"enableDnssec"`
	EnableECS         bool            `json:"enableEcs"`
	RateLimitQPS      int             `json:"rateLimitQps"`
	WebhookURL        string          `json:"webhookUrl,omitempty"`
}

// CacheConfig controls the DNS response cache.
type CacheConfig struct {
	Enabled         bool   `json:"enabled"`
	MaxEntries      int    `json:"maxEntries"`
	MinTTLSeconds   uint32 `json:"minTtlSeconds"`
	MaxTTLSeconds   uint32 `json:"maxTtlSeconds"`
	ServeStale      bool   `json:"serveStale"`
	StaleTTLSeconds uint32 `json:"staleTtlSeconds"`
}

// Config is the root ShieldDNS configuration.
type Config struct {
	DNSListen        string            `json:"dnsListen"`
	EnableTCP        bool              `json:"enableTcp"`
	HTTPListen       string            `json:"httpListen"`
	EnableDoH        bool              `json:"enableDoh"`
	AdminToken       string            `json:"adminToken,omitempty"`
	UpstreamStrategy string            `json:"upstreamStrategy"` // "fastest", "failover", "round-robin"
	Upstreams        []string          `json:"upstreams"`
	UpstreamTimeout  int               `json:"upstreamTimeoutMs"`
	FallbackEnabled  bool              `json:"fallbackEnabled"`
	FallbackUpstream string            `json:"fallbackUpstream,omitempty"`
	BlockMode        string            `json:"blockMode"` // "null-ip", "nxdomain", "refused", "block-page"
	BuiltInLists     bool              `json:"builtInLists"`
	Blocklists       []BlocklistSource `json:"blocklists,omitempty"`
	// BlocklistUpdateHours is how often remote blocklists are re-downloaded (default 12).
	BlocklistUpdateHours int `json:"blocklistUpdateHours,omitempty"`
	// BlockDoHCanary answers NXDOMAIN for use-application-dns.net so browsers
	// disable their built-in DNS-over-HTTPS and keep using ShieldDNS.
	BlockDoHCanary  bool            `json:"blockDohCanary"`
	CustomRules     []string        `json:"customRules,omitempty"`
	BlockedServices []string        `json:"blockedServices,omitempty"`
	Rewrites        []RewriteRule   `json:"rewrites,omitempty"`
	Clients         []ClientProfile `json:"clients,omitempty"`
	Apps            []AppBypass     `json:"apps,omitempty"`
	Schedules       []ScheduleRule  `json:"schedules,omitempty"`
	Security        SecurityConfig  `json:"security"`
	Cache           CacheConfig     `json:"cache"`
	CacheSizePreset string          `json:"cacheSizePreset,omitempty"` // "32 MB", "64 MB", "128 MB", "256 MB"
	QueryLogSize    int             `json:"queryLogSize"`
	DisableQueryLog bool            `json:"disableQueryLog,omitempty"`
	LogRetention    string          `json:"logRetention,omitempty"` // "24h", "7d", "30d"
	DisableIPv6     bool            `json:"disableIpv6,omitempty"`
	ThemeID         string          `json:"themeId,omitempty"` // "midnight", "ocean", "forest", "sunset", "violet", "slate-light", "sand-light"

	ConfigPath string `json:"-"`
}

func boolPtr(b bool) *bool { return &b }

// DefaultBlocklists returns the 10 curated blocklists shared across ShieldDNS platforms
// (preserving StevenBlack Hosts, AdGuard DNS Filter, and oisd Big among the active feeds).
func DefaultBlocklists() []BlocklistSource {
	return []BlocklistSource{
		{
			ID: "bl-ads", Name: "ShieldDNS Core Ads & Adware", Category: "Ads",
			URL:         "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt",
			Description: "Blocks banner networks, pop-unders, video pre-roll ad servers, and mobile SDK ads (AdGuard DNS Filter).",
			Domains:     142850, Updated: "Auto-sync (12h)", Enabled: true,
		},
		{
			ID: "bl-trackers", Name: "Cross-Site Trackers & Telemetry", Category: "Trackers",
			URL:         "https://big.oisd.nl/domainswild",
			Description: "Stops behavioral fingerprinting, session replay beacons, and OS analytics (oisd Big).",
			Domains:     98420, Updated: "Auto-sync (12h)", Enabled: true,
		},
		{
			ID: "bl-malware", Name: "Malware & Ransomware Hosts", Category: "Malware",
			URL:         "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
			Description: "Blocks known command-and-control servers, exploit kits, and payload droppers (StevenBlack Hosts).",
			Domains:     64310, Updated: "Auto-sync (12h)", Enabled: true,
		},
		{
			ID: "bl-phishing", Name: "Phishing & Credential Fraud", Category: "Phishing",
			URL:         "https://phishing.army/download/phishing_army_blocklist.txt",
			Description: "Protects against lookalike banking domains and fake login portals.",
			Domains:     51900, Updated: "Auto-sync (12h)", Enabled: true,
		},
		{
			ID: "bl-crypto", Name: "Cryptojacking & Mining Pools", Category: "Crypto-Mining",
			URL:         "https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/hosts.txt",
			Description: "Prevents browser-based coin miners and unauthorized stratum pool connections.",
			Domains:     19480, Updated: "Auto-sync (12h)", Enabled: true,
		},
		{
			ID: "bl-iot", Name: "Smart TV & IoT Telemetry", Category: "Trackers",
			URL:         "https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/SmartTV.txt",
			Description: "Silences automatic content recognition (ACR) beacons on smart TVs and appliances.",
			Domains:     16920, Updated: "Auto-sync (12h)", Enabled: true,
		},
		{
			ID: "bl-adult", Name: "Adult & Explicit Domains", Category: "Adult",
			URL:         "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts",
			Description: "Comprehensive blocklist covering explicit content hosts and adult networks.",
			Domains:     185600, Updated: "On demand", Enabled: false,
		},
		{
			ID: "bl-gambling", Name: "Gambling & Sportsbooks", Category: "Gambling",
			URL:         "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling-only/hosts",
			Description: "Blocks online casinos, betting exchanges, and unregulated lottery portals.",
			Domains:     34250, Updated: "On demand", Enabled: false,
		},
		{
			ID: "bl-social", Name: "Social Widgets & Like Pixels", Category: "Social",
			URL:         "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/social-only/hosts",
			Description: "Removes embedded social comment trackers and cross-site share widgets.",
			Domains:     28740, Updated: "On demand", Enabled: false,
		},
		{
			ID: "bl-scam", Name: "Newly Registered Threat Domains", Category: "Threat Intel",
			URL:         "https://urlhaus.abuse.ch/downloads/hostfile/",
			Description: "Filters disposable spam, malware distribution hosts, and high-risk domains.",
			Domains:     43150, Updated: "Auto-sync (12h)", Enabled: true,
		},
	}
}

// DefaultDevices returns starter LAN device profiles used when initializing client policies.
func DefaultDevices() []ClientProfile {
	return []ClientProfile{
		{ID: "dev-1", Name: "Workstation Pro", CIDRs: []string{"192.168.1.101"}, MAC: "A4:83:E7:2B:91:04", Type: "desktop", Online: boolPtr(true), Profile: "Standard"},
		{ID: "dev-2", Name: "Studio Ultrabook", CIDRs: []string{"192.168.1.102"}, MAC: "F0:18:98:4C:12:8A", Type: "laptop", Online: boolPtr(true), Profile: "Standard"},
		{ID: "dev-3", Name: "Primary Smartphone", CIDRs: []string{"192.168.1.103"}, MAC: "3C:22:FB:89:41:D2", Type: "phone", Online: boolPtr(true), Profile: "Strict", DailyLimit: 35000},
		{ID: "dev-4", Name: "Living Room 4K TV", CIDRs: []string{"192.168.1.104"}, MAC: "70:56:81:9E:30:11", Type: "tv", Online: boolPtr(true), Profile: "Strict", DailyLimit: 25000, Schedules: []ScheduleRule{{Name: "Bedtime", Start: "00:00", End: "06:00", Enabled: true}}},
		{ID: "dev-5", Name: "Learning Tablet", CIDRs: []string{"192.168.1.105"}, MAC: "D8:BB:2C:74:05:E9", Type: "tablet", Online: boolPtr(true), Profile: "Kids", SafeSearch: true, DailyLimit: 15000, Schedules: []ScheduleRule{{Name: "Bedtime", Start: "20:30", End: "07:00", Services: []string{"youtube", "tiktok", "roblox"}, Enabled: true}}},
		{ID: "dev-6", Name: "Media Game Console", CIDRs: []string{"192.168.1.106"}, MAC: "58:CB:52:1A:67:F3", Type: "console", Online: boolPtr(false), Profile: "Standard", DailyLimit: 20000, Schedules: []ScheduleRule{{Name: "Bedtime", Start: "22:30", End: "07:00", Enabled: true}}},
		{ID: "dev-7", Name: "Home Storage NAS", CIDRs: []string{"192.168.1.107"}, MAC: "00:11:32:AD:84:C0", Type: "server", Online: boolPtr(true), Profile: "Off", BypassBlocking: true},
		{ID: "dev-8", Name: "Kitchen Smart Hub", CIDRs: []string{"192.168.1.108"}, MAC: "B4:F1:DA:39:22:7B", Type: "iot", Online: boolPtr(false), Profile: "Strict", DailyLimit: 8000},
	}
}

// DefaultApps returns the default split-DNS application bypass list.
func DefaultApps() []AppBypass {
	return []AppBypass{
		{ID: "app-1", Name: "National Banking Suite", Package: "com.bank.secureclient", Category: "Banking", Bypass: true, Note: "Prevents strict TLS certificate pinning failures", Domains: []string{"secure-banking-api.net"}},
		{ID: "app-2", Name: "VaultPay Mobile Wallet", Package: "com.vaultpay.wallet", Category: "Banking", Bypass: true, Note: "Direct payment gateway DNS resolution", Domains: []string{"api.vaultpay.io"}},
		{ID: "app-3", Name: "Corporate WireGuard VPN", Package: "com.wireguard.tunnel", Category: "Work & VPN", Bypass: true, Note: "Allows internal split-horizon enterprise domains", Domains: []string{"vpn.corp-gateway.internal"}},
		{ID: "app-4", Name: "Enterprise SSO Authenticator", Package: "com.sso.authagent", Category: "Work & VPN", Bypass: false, Note: "Zero-trust identity token verification service", Domains: []string{"login.sso-provider.com"}},
		{ID: "app-5", Name: "Remote Workstation Client", Package: "com.rdp.workstation", Category: "Work & VPN", Bypass: false, Note: "Low-latency remote desktop session broker", Domains: []string{"broker.rdp-cloud.net"}},
		{ID: "app-6", Name: "Chromium Developer Build", Package: "org.chromium.browser", Category: "Browsers", Bypass: false, Note: "Web testing browser with standard DNS filtering"},
		{ID: "app-7", Name: "Firefox Nightly", Package: "org.mozilla.nightly", Category: "Browsers", Bypass: false, Note: "Secondary browser obeying network DNS rules"},
		{ID: "app-8", Name: "Cinema 4K Stream Player", Package: "tv.cinema.streamapp", Category: "Streaming", Bypass: false, Note: "DRM license check & CDN manifest lookups"},
		{ID: "app-9", Name: "Lossless Hi-Fi Audio", Package: "audio.hifi.desktop", Category: "Streaming", Bypass: false, Note: "FLAC media streaming endpoints"},
		{ID: "app-10", Name: "Anti-Cheat Kernel Bootstrap", Package: "gg.anticheat.guard", Category: "Gaming", Bypass: true, Note: "Whitelisted so multiplayer heartbeat checks never drop", Domains: []string{"heartbeat.anticheat-guard.gg"}},
		{ID: "app-11", Name: "Cloud Game Streamer", Package: "gg.cloudplay.client", Category: "Gaming", Bypass: false, Note: "WebRTC stun/turn discovery lookups"},
		{ID: "app-12", Name: "System Firmware Updater", Package: "sys.os.fwupdater", Category: "System", Bypass: true, Note: "Guarantees OS security patch delivery", Domains: []string{"updates.os-firmware.org"}},
	}
}

// Default returns a production-ready default ShieldDNS configuration.
func Default() *Config {
	return &Config{
		DNSListen:        "127.0.0.1:5353",
		EnableTCP:        true,
		HTTPListen:       "127.0.0.1:3080",
		EnableDoH:        true,
		UpstreamStrategy: "fastest",
		Upstreams: []string{
			"https://cloudflare-dns.com/dns-query",
			"https://dns.quad9.net/dns-query",
			"tls://1.1.1.1:853",
			"udp://1.1.1.1:53",
		},
		UpstreamTimeout:      4000,
		FallbackEnabled:      true,
		FallbackUpstream:     "udp://9.9.9.9:53",
		BlockMode:            "null-ip",
		BuiltInLists:         true,
		Blocklists:           DefaultBlocklists(),
		BlocklistUpdateHours: 12,
		BlockDoHCanary:       true,
		Clients:              DefaultDevices(),
		Apps:                 DefaultApps(),
		Rewrites: []RewriteRule{
			{Domain: "shield.local", Type: "A", Answer: "127.0.0.1", TTL: 300},
		},
		Security: SecurityConfig{
			CNAMEUncloaking:   true,
			RebindingGuard:    true,
			RebindingExempt:   []string{"*.home.lab", "*.local", "plex.direct"},
			ThreatDetector:    "block",
			EntropyThreshold:  4.1,
			MaxSubdomainDepth: 7,
			MaxLabelLength:    48,
			SafeSearch:        false,
			YouTubeMode:       "Strict",
			EnableDNSSEC:      true,
			EnableECS:         false,
			RateLimitQPS:      150,
		},
		Cache: CacheConfig{
			Enabled:         true,
			MaxEntries:      20000,
			MinTTLSeconds:   60,
			MaxTTLSeconds:   86400,
			ServeStale:      true,
			StaleTTLSeconds: 3600,
		},
		CacheSizePreset: "128 MB",
		QueryLogSize:    5000,
		LogRetention:    "7d",
	}
}

// Load loads shielddns.json from explicitPath or workDir/shielddns.json (falling back to Default).
func Load(workDir, explicitPath string) (*Config, error) {
	if workDir == "" {
		workDir = "."
	}
	cfg := Default()

	target := explicitPath
	required := explicitPath != ""
	if target == "" {
		target = filepath.Join(workDir, DefaultConfigFile)
	}

	data, err := os.ReadFile(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !required {
			cfg.ConfigPath = target
			if err := cfg.Validate(); err != nil {
				return nil, err
			}
			return cfg, nil
		}
		return nil, fmt.Errorf("read config %q: %w", target, err)
	}

	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", target, err)
	}
	cfg.ConfigPath = target
	// Merge in any missing default remote feeds; a feed present but disabled stays disabled.
	have := make(map[string]bool, len(cfg.Blocklists))
	for _, src := range cfg.Blocklists {
		if src.URL != "" {
			have[src.URL] = true
		}
		if src.ID != "" {
			have[src.ID] = true
		}
	}
	for _, def := range DefaultBlocklists() {
		if !have[def.URL] && !have[def.ID] {
			cfg.Blocklists = append(cfg.Blocklists, def)
		}
	}
	if len(cfg.Apps) == 0 {
		cfg.Apps = DefaultApps()
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Save atomically persists the configuration to disk.
func (c *Config) Save() error {
	if c.ConfigPath == "" {
		return nil
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(c.ConfigPath), 0o755); err != nil {
		return err
	}
	tmp := c.ConfigPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.ConfigPath)
}

// Clone returns a deep copy of Config so callers cannot race on shared slices or maps.
func (c *Config) Clone() *Config {
	if c == nil {
		return nil
	}
	cp := *c
	cp.Upstreams = append([]string(nil), c.Upstreams...)
	cp.Blocklists = append([]BlocklistSource(nil), c.Blocklists...)
	cp.CustomRules = append([]string(nil), c.CustomRules...)
	cp.BlockedServices = append([]string(nil), c.BlockedServices...)
	cp.Rewrites = append([]RewriteRule(nil), c.Rewrites...)
	cp.Security.RebindingExempt = append([]string(nil), c.Security.RebindingExempt...)

	if c.Security.SafeSearchEngines != nil {
		cp.Security.SafeSearchEngines = make(map[string]bool, len(c.Security.SafeSearchEngines))
		for k, v := range c.Security.SafeSearchEngines {
			cp.Security.SafeSearchEngines[k] = v
		}
	}

	if len(c.Apps) > 0 {
		cp.Apps = make([]AppBypass, len(c.Apps))
		for i, app := range c.Apps {
			app.Domains = append([]string(nil), app.Domains...)
			cp.Apps[i] = app
		}
	} else {
		cp.Apps = nil
	}

	if len(c.Schedules) > 0 {
		cp.Schedules = make([]ScheduleRule, len(c.Schedules))
		for i, sc := range c.Schedules {
			sc.Services = append([]string(nil), sc.Services...)
			cp.Schedules[i] = sc
		}
	} else {
		cp.Schedules = nil
	}

	if len(c.Clients) > 0 {
		cp.Clients = make([]ClientProfile, len(c.Clients))
		for i, cl := range c.Clients {
			cl.CIDRs = append([]string(nil), cl.CIDRs...)
			cl.BlockedServices = append([]string(nil), cl.BlockedServices...)
			if cl.Online != nil {
				v := *cl.Online
				cl.Online = &v
			}
			if len(cl.Schedules) > 0 {
				cl.Schedules = make([]ScheduleRule, len(cl.Schedules))
				for j, sc := range c.Clients[i].Schedules {
					sc.Services = append([]string(nil), sc.Services...)
					cl.Schedules[j] = sc
				}
			}
			cp.Clients[i] = cl
		}
	} else {
		cp.Clients = nil
	}
	return &cp
}

// Validate normalizes and validates configuration settings.
func (c *Config) Validate() error {
	if c.UpstreamStrategy == "" {
		c.UpstreamStrategy = "fastest"
	}
	switch c.UpstreamStrategy {
	case "fastest", "failover", "round-robin":
	default:
		return fmt.Errorf("invalid upstreamStrategy %q (expected fastest, failover, or round-robin)", c.UpstreamStrategy)
	}

	if c.BlockMode == "" {
		c.BlockMode = "null-ip"
	}
	switch c.BlockMode {
	case "null-ip", "nxdomain", "refused", "block-page":
	default:
		return fmt.Errorf("invalid blockMode %q (expected null-ip, nxdomain, refused, or block-page)", c.BlockMode)
	}

	if c.Security.ThreatDetector == "" {
		c.Security.ThreatDetector = "alert"
	}
	switch c.Security.ThreatDetector {
	case "off", "alert", "block":
	default:
		return fmt.Errorf("invalid security.threatDetector %q (expected off, alert, or block)", c.Security.ThreatDetector)
	}

	if c.Security.EntropyThreshold <= 0 {
		c.Security.EntropyThreshold = 4.1
	}
	if c.Security.MaxSubdomainDepth <= 0 {
		c.Security.MaxSubdomainDepth = 7
	}
	if c.Security.MaxLabelLength <= 0 {
		c.Security.MaxLabelLength = 48
	}
	if c.UpstreamTimeout <= 0 {
		c.UpstreamTimeout = 4000
	}
	if c.Cache.MaxEntries <= 0 {
		c.Cache.MaxEntries = 10000
	}
	if c.Cache.MaxTTLSeconds == 0 {
		c.Cache.MaxTTLSeconds = 86400
	}
	if c.QueryLogSize <= 0 {
		c.QueryLogSize = 5000
	}
	if c.BlocklistUpdateHours <= 0 {
		c.BlocklistUpdateHours = 12
	}

	// Validate client CIDRs & client schedules
	for _, cl := range c.Clients {
		for _, cidr := range cl.CIDRs {
			if strings.Contains(cidr, "/") {
				if _, _, err := net.ParseCIDR(cidr); err != nil {
					return fmt.Errorf("client %q: invalid CIDR %q: %w", cl.Name, cidr, err)
				}
			} else if net.ParseIP(cidr) == nil {
				return fmt.Errorf("client %q: invalid IP %q", cl.Name, cidr)
			}
		}
		for _, sc := range cl.Schedules {
			if err := validateSchedule(sc); err != nil {
				return fmt.Errorf("client %q: %w", cl.Name, err)
			}
		}
	}

	// Validate global schedules
	for _, sc := range c.Schedules {
		if err := validateSchedule(sc); err != nil {
			return err
		}
	}

	// Validate rewrites
	for i := range c.Rewrites {
		rw := &c.Rewrites[i]
		rw.Domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rw.Domain), "."))
		rw.Answer = strings.TrimSpace(rw.Answer)
		if rw.Domain == "" || rw.Answer == "" {
			return fmt.Errorf("rewrite #%d: domain and answer are required", i+1)
		}
		if rw.Type == "" {
			if ip := net.ParseIP(rw.Answer); ip != nil {
				if ip.To4() != nil {
					rw.Type = "A"
				} else {
					rw.Type = "AAAA"
				}
			} else {
				rw.Type = "CNAME"
			}
		}
		rw.Type = strings.ToUpper(rw.Type)
		switch rw.Type {
		case "A":
			ip := net.ParseIP(rw.Answer)
			if ip == nil || ip.To4() == nil {
				return fmt.Errorf("rewrite #%d (%s): invalid IPv4 address %q for A record", i+1, rw.Domain, rw.Answer)
			}
		case "AAAA":
			ip := net.ParseIP(rw.Answer)
			if ip == nil || ip.To4() != nil {
				return fmt.Errorf("rewrite #%d (%s): invalid IPv6 address %q for AAAA record", i+1, rw.Domain, rw.Answer)
			}
		case "CNAME", "TXT":
		default:
			return fmt.Errorf("rewrite #%d (%s): invalid type %q (expected A, AAAA, CNAME, or TXT)", i+1, rw.Domain, rw.Type)
		}
		if rw.TTL == 0 {
			rw.TTL = 300
		}
	}

	return nil
}

func validateSchedule(sc ScheduleRule) error {
	if !isValidHHMM(sc.Start) || !isValidHHMM(sc.End) {
		return fmt.Errorf("schedule %q: start (%q) and end (%q) must be HH:MM (00:00-23:59)", sc.Name, sc.Start, sc.End)
	}
	return nil
}

func isValidHHMM(s string) bool {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) != 2 {
		return false
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	return err1 == nil && err2 == nil && h >= 0 && h <= 23 && m >= 0 && m <= 59
}
