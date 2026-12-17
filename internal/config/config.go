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
	Name    string `json:"name"`
	URL     string `json:"url,omitempty"`
	File    string `json:"file,omitempty"`
	Enabled bool   `json:"enabled"`
}

// ScheduleRule blocks listed services during a daily HH:MM–HH:MM window.
type ScheduleRule struct {
	Name     string   `json:"name"`
	Start    string   `json:"start"` // "22:00"
	End      string   `json:"end"`   // "07:00"
	Services []string `json:"services"`
	Enabled  bool     `json:"enabled"`
}

// ClientProfile applies per-IP or per-CIDR overrides.
type ClientProfile struct {
	Name            string         `json:"name"`
	CIDRs           []string       `json:"cidrs"` // IP or CIDR e.g. "192.168.1.50" or "192.168.1.0/24"
	SafeSearch      bool           `json:"safeSearch,omitempty"`
	BlockedServices []string       `json:"blockedServices,omitempty"`
	Schedules       []ScheduleRule `json:"schedules,omitempty"`
	BypassBlocking  bool           `json:"bypassBlocking,omitempty"`
	RateLimitQPS    int            `json:"rateLimitQps,omitempty"`
}

// SecurityConfig controls advanced threat shields.
type SecurityConfig struct {
	CNAMEUncloaking   bool     `json:"cnameUncloaking"`
	RebindingGuard    bool     `json:"rebindingGuard"`
	RebindingExempt   []string `json:"rebindingExempt,omitempty"`
	ThreatDetector    string   `json:"threatDetector"` // "off", "alert", "block"
	EntropyThreshold  float64  `json:"entropyThreshold"`
	MaxSubdomainDepth int      `json:"maxSubdomainDepth"`
	MaxLabelLength    int      `json:"maxLabelLength"`
	SafeSearch        bool     `json:"safeSearch"`
	RateLimitQPS      int      `json:"rateLimitQps"`
	WebhookURL        string   `json:"webhookUrl,omitempty"`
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
	BlockMode        string            `json:"blockMode"` // "null-ip", "nxdomain", "refused"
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
	Schedules       []ScheduleRule  `json:"schedules,omitempty"`
	Security        SecurityConfig  `json:"security"`
	Cache           CacheConfig     `json:"cache"`
	QueryLogSize    int             `json:"queryLogSize"`

	ConfigPath string `json:"-"`
}

// DefaultBlocklists returns the large maintained remote feeds enabled out of
// the box. Without these ShieldDNS only has the ~81-rule built-in starter
// list, which lets most ad/tracker domains through.
func DefaultBlocklists() []BlocklistSource {
	return []BlocklistSource{
		{Name: "StevenBlack Hosts", URL: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", Enabled: true},
		{Name: "AdGuard DNS Filter", URL: "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt", Enabled: true},
		{Name: "oisd Big", URL: "https://big.oisd.nl/domainswild", Enabled: true},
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
		BlockMode:            "null-ip",
		BuiltInLists:         true,
		Blocklists:           DefaultBlocklists(),
		BlocklistUpdateHours: 12,
		BlockDoHCanary:       true,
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
		QueryLogSize: 5000,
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
	// Older configs (created by `shielddns init`) only listed the local
	// custom list, so almost no ads were blocked. Merge in any missing
	// default remote feeds; a feed present but disabled stays disabled.
	have := make(map[string]bool, len(cfg.Blocklists))
	for _, src := range cfg.Blocklists {
		have[src.URL] = true
	}
	for _, def := range DefaultBlocklists() {
		if !have[def.URL] {
			cfg.Blocklists = append(cfg.Blocklists, def)
		}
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

// Clone returns a deep copy of Config so callers cannot race on shared slices.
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
	case "null-ip", "nxdomain", "refused":
	default:
		return fmt.Errorf("invalid blockMode %q (expected null-ip, nxdomain, or refused)", c.BlockMode)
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
