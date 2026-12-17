package filter

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ruhul-amin-xxl/shielddns/internal/config"
	"github.com/ruhul-amin-xxl/shielddns/internal/dnsmsg"
)

// Action describes the filtering decision for a domain.
type Action string

const (
	ActionAllow   Action = "allow"
	ActionBlock   Action = "block"
	ActionRewrite Action = "rewrite"
)

// Decision explains why a query was allowed, blocked, or rewritten.
type Decision struct {
	Action  Action              `json:"action"`
	Reason  string              `json:"reason,omitempty"`
	Rule    string              `json:"rule,omitempty"`
	Source  string              `json:"source,omitempty"`
	Rewrite *config.RewriteRule `json:"rewrite,omitempty"`
}

// Stats summarizes loaded filter rule counts.
type Stats struct {
	BlockRules     int `json:"blockRules"`
	AllowRules     int `json:"allowRules"`
	ImportantRules int `json:"importantRules"`
	RewriteRules   int `json:"rewriteRules"`
	BlockedSvcs    int `json:"blockedServices"`
	LoadedLists    int `json:"loadedLists"`
}

type ruleEntry struct {
	rule   string
	source string
}

type compiledClient struct {
	profile config.ClientProfile
	nets    []*net.IPNet
	ips     []net.IP
}

// Engine performs O(labels) domain filtering, allowlisting, service blocking,
// SafeSearch enforcement, schedules, and custom DNS rewrites.
type Engine struct {
	mu             sync.RWMutex
	blocked        map[string]ruleEntry
	allowed        map[string]ruleEntry
	importantBlock map[string]ruleEntry
	rewritesExact  map[string]config.RewriteRule
	rewritesWild   map[string]config.RewriteRule // suffix without "*."
	serviceMap     map[string][]string           // service ID -> domains
	globalServices map[string]bool
	globalScheds   []config.ScheduleRule
	globalSafe     bool
	clients        []compiledClient
	remoteCache    map[string]string // URL -> last fetched rules payload
	loadedLists    int
	blockDoHCanary bool
	pausedUntil    time.Time
	nowFunc        func() time.Time
}

// NewEngine constructs an Engine from cfg (loading built-in lists, custom rules,
// local blocklist files, rewrites, services, and client profiles).
func NewEngine(cfg *config.Config) (*Engine, error) {
	e := &Engine{
		serviceMap:  make(map[string][]string, len(ServiceCatalog)),
		remoteCache: make(map[string]string),
		nowFunc:     time.Now,
	}
	for _, svc := range ServiceCatalog {
		e.serviceMap[svc.ID] = svc.Domains
	}
	if err := e.Reload(context.Background(), cfg, false); err != nil {
		return nil, err
	}
	return e, nil
}

// Reload rebuilds all lookup tables from cfg. If fetchRemote is true, enabled HTTP(S) blocklist URLs are downloaded.
func (e *Engine) Reload(ctx context.Context, cfg *config.Config, fetchRemote bool) error {
	blocked := make(map[string]ruleEntry, 1024)
	allowed := make(map[string]ruleEntry, 64)
	impBlock := make(map[string]ruleEntry, 32)
	loadedLists := 0

	if cfg.BuiltInLists {
		parseRulesReader(strings.NewReader(BuiltInStarterRules), "builtin-privacy", blocked, allowed, impBlock)
		loadedLists++
	}

	baseDir := "."
	if cfg.ConfigPath != "" {
		baseDir = filepath.Dir(cfg.ConfigPath)
	}

	var warnings []string

	// Fetch remote feeds in parallel first (the default feeds are several MB
	// each; sequential downloads made startup and updates slow). A failed
	// feed must never abort the reload or drop the other lists: fall back to
	// the last cached copy, or skip that feed and report a warning.
	type fetchResult struct {
		body string
		err  error
	}
	fetched := make(map[string]fetchResult)
	if fetchRemote {
		var fetchWG sync.WaitGroup
		var fetchMu sync.Mutex
		for _, src := range cfg.Blocklists {
			if !src.Enabled || src.URL == "" || src.File != "" {
				continue
			}
			fetchWG.Add(1)
			go func(url string) {
				defer fetchWG.Done()
				body, err := downloadRemoteBlocklist(ctx, url)
				fetchMu.Lock()
				fetched[url] = fetchResult{body: body, err: err}
				fetchMu.Unlock()
			}(src.URL)
		}
		fetchWG.Wait()
	}

	for _, src := range cfg.Blocklists {
		if !src.Enabled {
			continue
		}
		name := src.Name
		if name == "" {
			name = src.File
			if name == "" {
				name = src.URL
			}
		}
		if src.File != "" {
			p := src.File
			if !filepath.IsAbs(p) {
				p = filepath.Join(baseDir, p)
			}
			f, err := os.Open(p)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("open blocklist %q (%s): %v", name, p, err))
				continue
			}
			parseRulesReader(f, name, blocked, allowed, impBlock)
			_ = f.Close()
			loadedLists++
		} else if src.URL != "" {
			e.mu.RLock()
			cachedBody, hasCached := e.remoteCache[src.URL]
			e.mu.RUnlock()

			if fetchRemote {
				res := fetched[src.URL]
				body := res.body
				if res.err != nil {
					if !hasCached {
						warnings = append(warnings, fmt.Sprintf("fetch blocklist %q (%s): %v", name, src.URL, res.err))
						continue
					}
					warnings = append(warnings, fmt.Sprintf("fetch blocklist %q failed (%v); using cached copy", name, res.err))
					body = cachedBody
				} else {
					e.mu.Lock()
					e.remoteCache[src.URL] = body
					e.mu.Unlock()
				}
				parseRulesReader(strings.NewReader(body), name, blocked, allowed, impBlock)
				loadedLists++
			} else if hasCached {
				parseRulesReader(strings.NewReader(cachedBody), name, blocked, allowed, impBlock)
				loadedLists++
			}
		}
	}

	// Custom rules always applied last so user overrides take effect cleanly.
	if len(cfg.CustomRules) > 0 {
		parseRulesReader(strings.NewReader(strings.Join(cfg.CustomRules, "\n")), "custom", blocked, allowed, impBlock)
	}

	rwExact := make(map[string]config.RewriteRule, len(cfg.Rewrites))
	rwWild := make(map[string]config.RewriteRule)
	for _, rw := range cfg.Rewrites {
		dom := dnsmsg.NormalizeDomain(rw.Domain)
		if strings.HasPrefix(dom, "*.") {
			rwWild[strings.TrimPrefix(dom, "*.")] = rw
		} else if dom != "" {
			rwExact[dom] = rw
		}
	}

	globalSvcs := make(map[string]bool, len(cfg.BlockedServices))
	for _, id := range cfg.BlockedServices {
		globalSvcs[strings.ToLower(strings.TrimSpace(id))] = true
	}

	var clients []compiledClient
	for _, cl := range cfg.Clients {
		cc := compiledClient{profile: cl}
		for _, raw := range cl.CIDRs {
			if strings.Contains(raw, "/") {
				if _, ipNet, err := net.ParseCIDR(raw); err == nil {
					cc.nets = append(cc.nets, ipNet)
				}
			} else if ip := net.ParseIP(raw); ip != nil {
				cc.ips = append(cc.ips, ip)
			}
		}
		clients = append(clients, cc)
	}

	e.mu.Lock()
	e.blocked = blocked
	e.allowed = allowed
	e.importantBlock = impBlock
	e.rewritesExact = rwExact
	e.rewritesWild = rwWild
	e.globalServices = globalSvcs
	e.globalScheds = append([]config.ScheduleRule(nil), cfg.Schedules...)
	e.globalSafe = cfg.Security.SafeSearch
	e.clients = clients
	e.loadedLists = loadedLists
	e.blockDoHCanary = cfg.BlockDoHCanary
	e.mu.Unlock()
	if len(warnings) > 0 {
		// Rules from the feeds that did load are already live; surface the
		// failures so callers can log them instead of failing silently.
		return fmt.Errorf("%s", strings.Join(warnings, "; "))
	}
	return nil
}

// Pause temporarily suspends ad/service blocking for the specified duration (0 resumes immediately).
func (e *Engine) Pause(d time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if d <= 0 {
		e.pausedUntil = time.Time{}
	} else {
		e.pausedUntil = e.nowFunc().Add(d)
	}
}

// PausedUntil returns the timestamp until which filtering is paused (zero value if active).
func (e *Engine) PausedUntil() time.Time {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.pausedUntil.After(e.nowFunc()) {
		return e.pausedUntil
	}
	return time.Time{}
}

// MatchClient finds the first matching ClientProfile for a client IP string.
func (e *Engine) MatchClient(clientIP string) *config.ClientProfile {
	ip := net.ParseIP(clientIP)
	if ip == nil {
		return nil
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	for i := range e.clients {
		c := &e.clients[i]
		for _, exact := range c.ips {
			if exact.Equal(ip) {
				cp := c.profile
				return &cp
			}
		}
		for _, ipNet := range c.nets {
			if ipNet.Contains(ip) {
				cp := c.profile
				return &cp
			}
		}
	}
	return nil
}

// Evaluate determines whether a domain should be rewritten, blocked, or allowed for the given client IP.
func (e *Engine) Evaluate(domain string, clientIP string) Decision {
	dom := dnsmsg.NormalizeDomain(domain)
	if dom == "" {
		return Decision{Action: ActionAllow}
	}

	e.mu.RLock()
	defer e.mu.RUnlock()

	now := e.nowFunc()

	// 1. Custom local DNS rewrites always apply (even when ad-blocking is paused).
	if rw, ok := e.matchRewriteLocked(dom); ok {
		rwCopy := rw
		return Decision{
			Action:  ActionRewrite,
			Reason:  "custom-rewrite",
			Rule:    rw.Domain + " -> " + rw.Answer,
			Source:  "rewrites",
			Rewrite: &rwCopy,
		}
	}

	// 1b. DoH canary: answering NXDOMAIN for use-application-dns.net tells
	// Firefox (and other browsers honouring the canary) to disable built-in
	// DNS-over-HTTPS, so clients cannot bypass ShieldDNS filtering.
	if e.blockDoHCanary && dom == "use-application-dns.net" {
		return Decision{Action: ActionBlock, Reason: "doh-canary", Rule: "use-application-dns.net", Source: "doh-guard"}
	}

	// Check client profile overrides
	var profile *config.ClientProfile
	if ip := net.ParseIP(clientIP); ip != nil {
		for i := range e.clients {
			if clientMatchesIP(&e.clients[i], ip) {
				profile = &e.clients[i].profile
				break
			}
		}
	}

	// Bypass if globally paused or client profile disables blocking.
	if e.pausedUntil.After(now) || (profile != nil && profile.BypassBlocking) {
		return Decision{Action: ActionAllow, Reason: "bypassed"}
	}

	// 2. Important block rules ($important) override allowlists.
	if ent, ok := matchSuffixMap(dom, e.importantBlock); ok {
		return Decision{Action: ActionBlock, Reason: "important-rule", Rule: ent.rule, Source: ent.source}
	}

	// 3. Explicit allowlist exceptions (@@||domain^).
	if ent, ok := matchSuffixMap(dom, e.allowed); ok {
		return Decision{Action: ActionAllow, Reason: "allowlist", Rule: ent.rule, Source: ent.source}
	}

	// 4. Service blockers (global + client + active schedules).
	if svcID, ok := e.matchBlockedServiceLocked(dom, profile, now); ok {
		return Decision{Action: ActionBlock, Reason: "service-blocked", Rule: "service:" + svcID, Source: "services"}
	}

	// 5. Standard blocklists.
	if ent, ok := matchSuffixMap(dom, e.blocked); ok {
		return Decision{Action: ActionBlock, Reason: "blocklist", Rule: ent.rule, Source: ent.source}
	}

	// 6. SafeSearch enforcement (global or per-client) for allowed search/video engines.
	safeSearch := e.globalSafe || (profile != nil && profile.SafeSearch)
	if safeSearch {
		if target, ok := SafeSearchTargets[dom]; ok {
			rw := config.RewriteRule{
				Domain: dom,
				Type:   "CNAME",
				Answer: target,
				TTL:    300,
			}
			return Decision{
				Action:  ActionRewrite,
				Reason:  "safesearch",
				Rule:    dom + " -> " + target,
				Source:  "safesearch",
				Rewrite: &rw,
			}
		}
	}

	return Decision{Action: ActionAllow}
}

// IsDomainBlocked checks strictly against blocklists & services (used by CNAME uncloaker).
func (e *Engine) IsDomainBlocked(domain string, clientIP string) (bool, Decision) {
	dec := e.Evaluate(domain, clientIP)
	return dec.Action == ActionBlock, dec
}

// Stats returns rule counts for telemetry and Web UI.
func (e *Engine) Stats() Stats {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return Stats{
		BlockRules:     len(e.blocked),
		AllowRules:     len(e.allowed),
		ImportantRules: len(e.importantBlock),
		RewriteRules:   len(e.rewritesExact) + len(e.rewritesWild),
		BlockedSvcs:    len(e.globalServices),
		LoadedLists:    e.loadedLists,
	}
}

func (e *Engine) matchRewriteLocked(dom string) (config.RewriteRule, bool) {
	if rw, ok := e.rewritesExact[dom]; ok {
		return rw, true
	}
	// Walk parent suffixes for wildcard matches (*.home.lab)
	cur := dom
	for {
		idx := strings.IndexByte(cur, '.')
		if idx < 0 {
			break
		}
		cur = cur[idx+1:]
		if rw, ok := e.rewritesWild[cur]; ok {
			return rw, true
		}
	}
	return config.RewriteRule{}, false
}

func (e *Engine) matchBlockedServiceLocked(dom string, profile *config.ClientProfile, now time.Time) (string, bool) {
	activeSvcs := make(map[string]bool, len(e.globalServices))
	for id := range e.globalServices {
		activeSvcs[id] = true
	}
	for _, sc := range e.globalScheds {
		if sc.Enabled && isWithinSchedule(now, sc.Start, sc.End) {
			for _, id := range sc.Services {
				activeSvcs[strings.ToLower(strings.TrimSpace(id))] = true
			}
		}
	}
	if profile != nil {
		for _, id := range profile.BlockedServices {
			activeSvcs[strings.ToLower(strings.TrimSpace(id))] = true
		}
		for _, sc := range profile.Schedules {
			if sc.Enabled && isWithinSchedule(now, sc.Start, sc.End) {
				for _, id := range sc.Services {
					activeSvcs[strings.ToLower(strings.TrimSpace(id))] = true
				}
			}
		}
	}
	if len(activeSvcs) == 0 {
		return "", false
	}

	for svcID := range activeSvcs {
		for _, target := range e.serviceMap[svcID] {
			if dom == target || strings.HasSuffix(dom, "."+target) {
				return svcID, true
			}
		}
	}
	return "", false
}

func matchSuffixMap(dom string, m map[string]ruleEntry) (ruleEntry, bool) {
	if len(m) == 0 {
		return ruleEntry{}, false
	}
	cur := dom
	for {
		if ent, ok := m[cur]; ok {
			return ent, true
		}
		idx := strings.IndexByte(cur, '.')
		if idx < 0 {
			return ruleEntry{}, false
		}
		cur = cur[idx+1:]
	}
}

func clientMatchesIP(c *compiledClient, ip net.IP) bool {
	for _, exact := range c.ips {
		if exact.Equal(ip) {
			return true
		}
	}
	for _, ipNet := range c.nets {
		if ipNet.Contains(ip) {
			return true
		}
	}
	return false
}

// isWithinSchedule evaluates HH:MM-HH:MM daily windows (including overnight windows like 22:00-07:00).
func isWithinSchedule(now time.Time, startStr, endStr string) bool {
	sMin, ok1 := parseHHMM(startStr)
	eMin, ok2 := parseHHMM(endStr)
	if !ok1 || !ok2 {
		return false
	}
	cur := now.Hour()*60 + now.Minute()
	if sMin <= eMin {
		return cur >= sMin && cur < eMin
	}
	// Overnight range (e.g. 22:00 to 07:00)
	return cur >= sMin || cur < eMin
}

func parseHHMM(s string) (int, bool) {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) != 2 {
		return 0, false
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}

// parseRulesReader parses Adblock, Hosts, Wildcard, and plain-domain blocklist formats.
func parseRulesReader(r io.Reader, source string, blocked, allowed, impBlock map[string]ruleEntry) {
	scanner := bufio.NewScanner(r)
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 1024*1024)

	for scanner.Scan() {
		rawLine := strings.TrimSpace(scanner.Text())
		if rawLine == "" || strings.HasPrefix(rawLine, "#") || strings.HasPrefix(rawLine, "!") || strings.HasPrefix(rawLine, "[") {
			continue
		}
		// Strip inline # comments
		if idx := strings.Index(rawLine, " #"); idx > 0 {
			rawLine = strings.TrimSpace(rawLine[:idx])
		}
		// Skip cosmetic / HTML element hiding rules
		if strings.Contains(rawLine, "##") || strings.Contains(rawLine, "#@#") {
			continue
		}
		// $badfilter rules disable another rule; they must not block by themselves.
		if strings.Contains(rawLine, "$badfilter") {
			continue
		}

		// Adblock exception rule: @@||example.com^
		if strings.HasPrefix(rawLine, "@@") {
			dom := extractRuleDomain(strings.TrimPrefix(rawLine, "@@"))
			if dom != "" {
				allowed[dom] = ruleEntry{rule: rawLine, source: source}
			}
			continue
		}

		// Adblock important rule: ||example.com^$important
		if strings.Contains(rawLine, "$important") {
			dom := extractRuleDomain(rawLine)
			if dom != "" {
				impBlock[dom] = ruleEntry{rule: rawLine, source: source}
			}
			continue
		}

		// Hosts format: "0.0.0.0 ads.example.com" or "127.0.0.1 tracker.example.com"
		fields := strings.Fields(rawLine)
		if len(fields) >= 2 && (fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1" || fields[0] == "::" || fields[0] == "::1") {
			for _, f := range fields[1:] {
				if strings.HasPrefix(f, "#") {
					break
				}
				dom := sanitizeDomainToken(f)
				if dom != "" && dom != "localhost" && dom != "localhost.localdomain" {
					blocked[dom] = ruleEntry{rule: rawLine, source: source}
				}
			}
			continue
		}

		// Adblock domain rule (||domain.com^) or wildcard (*.domain.com) or plain domain
		dom := extractRuleDomain(rawLine)
		if dom != "" {
			blocked[dom] = ruleEntry{rule: rawLine, source: source}
		}
	}
}

func extractRuleDomain(rule string) string {
	s := strings.TrimSpace(rule)
	// Strip Adblock modifiers ($third-party, $important, etc.)
	if idx := strings.IndexByte(s, '$'); idx >= 0 {
		s = s[:idx]
	}
	s = strings.TrimPrefix(s, "||")
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, "|http://")
	s = strings.TrimPrefix(s, "|https://")
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimPrefix(s, "https://")
	// Stop at ^ or / or :
	for _, sep := range []byte{'^', '/', ':'} {
		if idx := strings.IndexByte(s, sep); idx >= 0 {
			s = s[:idx]
		}
	}
	return sanitizeDomainToken(s)
}

func sanitizeDomainToken(s string) string {
	dom := strings.TrimPrefix(dnsmsg.NormalizeDomain(s), ".")
	if dom == "" || !strings.Contains(dom, ".") || strings.ContainsAny(dom, "* ?/\\|@") {
		return ""
	}
	return dom
}

func downloadRemoteBlocklist(ctx context.Context, rawURL string) (string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "ShieldDNS/0.1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}
	limited := io.LimitReader(resp.Body, 64*1024*1024) // 64MB safety cap
	data, err := io.ReadAll(limited)
	if err != nil {
		return "", err
	}
	return string(data), nil
}
