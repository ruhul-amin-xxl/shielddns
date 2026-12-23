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
// SafeSearch enforcement, schedules, app bypasses, and custom DNS rewrites.
type Engine struct {
	mu                sync.RWMutex
	blocked           map[string]ruleEntry
	allowed           map[string]ruleEntry
	appBypassDomains  map[string]string // domain -> app name
	importantBlock    map[string]ruleEntry
	rewritesExact     map[string]config.RewriteRule
	rewritesWild      map[string]config.RewriteRule // suffix without "*."
	serviceMap        map[string][]string           // service ID -> domains
	globalServices    map[string]bool
	globalScheds      []config.ScheduleRule
	globalSafe        bool
	safeSearchEngines map[string]bool
	youtubeMode       string
	clients           []compiledClient
	remoteCache       map[string]string // URL -> last fetched rules payload
	listCounts        map[string]int    // list ID or URL -> parsed rule count
	loadedLists       int
	blockDoHCanary    bool
	pausedUntil       time.Time
	pauseTotal        time.Duration
	nowFunc           func() time.Time
}

// NewEngine constructs an Engine from cfg (loading built-in lists, custom rules,
// local blocklist files, rewrites, services, app bypasses, and client profiles).
func NewEngine(cfg *config.Config) (*Engine, error) {
	e := &Engine{
		serviceMap:  make(map[string][]string, len(ServiceCatalog)+len(LegacyServiceAliases)),
		remoteCache: make(map[string]string),
		listCounts:  make(map[string]int),
		nowFunc:     time.Now,
	}
	for k, doms := range LegacyServiceAliases {
		e.serviceMap[k] = doms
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
	listCounts := make(map[string]int, len(cfg.Blocklists))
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
		// Seed offline fallback rules for curated blocklists so toggling takes effect immediately offline.
		if seed, ok := CuratedListFallbackRules[src.ID]; ok {
			parseRulesReader(strings.NewReader(seed), name, blocked, allowed, impBlock)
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
			before := len(blocked)
			parseRulesReader(f, name, blocked, allowed, impBlock)
			_ = f.Close()
			if key := listKey(src); key != "" {
				listCounts[key] = maxInt(src.Domains, len(blocked)-before)
			}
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
				tmpBlk := make(map[string]ruleEntry)
				parseRulesReader(strings.NewReader(body), name, tmpBlk, allowed, impBlock)
				for k, v := range tmpBlk {
					blocked[k] = v
				}
				if key := listKey(src); key != "" {
					listCounts[key] = len(tmpBlk)
				}
				loadedLists++
			} else if hasCached {
				tmpBlk := make(map[string]ruleEntry)
				parseRulesReader(strings.NewReader(cachedBody), name, tmpBlk, allowed, impBlock)
				for k, v := range tmpBlk {
					blocked[k] = v
				}
				if key := listKey(src); key != "" {
					listCounts[key] = len(tmpBlk)
				}
				loadedLists++
			}
		}
	}

	// Custom rules always applied last so user overrides take effect cleanly.
	if len(cfg.CustomRules) > 0 {
		parseRulesReader(strings.NewReader(strings.Join(cfg.CustomRules, "\n")), "custom", blocked, allowed, impBlock)
	}

	appBypasses := make(map[string]string)
	for _, app := range cfg.Apps {
		if !app.Bypass {
			continue
		}
		for _, dom := range app.Domains {
			norm := dnsmsg.NormalizeDomain(dom)
			if norm != "" {
				appBypasses[norm] = app.Name
			}
		}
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

	var safeEngines map[string]bool
	if cfg.Security.SafeSearchEngines != nil {
		safeEngines = make(map[string]bool, len(cfg.Security.SafeSearchEngines))
		for k, v := range cfg.Security.SafeSearchEngines {
			safeEngines[strings.ToLower(k)] = v
		}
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
	e.appBypassDomains = appBypasses
	e.importantBlock = impBlock
	e.rewritesExact = rwExact
	e.rewritesWild = rwWild
	e.globalServices = globalSvcs
	e.globalScheds = append([]config.ScheduleRule(nil), cfg.Schedules...)
	e.globalSafe = cfg.Security.SafeSearch
	e.safeSearchEngines = safeEngines
	e.youtubeMode = cfg.Security.YouTubeMode
	e.clients = clients
	for k, v := range listCounts {
		e.listCounts[k] = v
	}
	e.loadedLists = loadedLists
	e.blockDoHCanary = cfg.BlockDoHCanary
	e.mu.Unlock()
	if len(warnings) > 0 {
		return fmt.Errorf("%s", strings.Join(warnings, "; "))
	}
	return nil
}

func listKey(src config.BlocklistSource) string {
	if src.ID != "" {
		return src.ID
	}
	if src.URL != "" {
		return src.URL
	}
	return src.File
}

// ListRuleCount returns the live parsed rule count for a blocklist if fetched, or its baseline count.
func (e *Engine) ListRuleCount(src config.BlocklistSource) int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if cnt, ok := e.listCounts[listKey(src)]; ok && cnt > 0 {
		return cnt
	}
	if src.Domains > 0 {
		return src.Domains
	}
	return 18500
}

// Pause temporarily suspends ad/service blocking for the specified duration (0 resumes immediately).
func (e *Engine) Pause(d time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if d <= 0 {
		e.pausedUntil = time.Time{}
		e.pauseTotal = 0
	} else {
		e.pausedUntil = e.nowFunc().Add(d)
		e.pauseTotal = d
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

// PauseTotalSeconds returns the total duration (in seconds) of the current active pause timer.
func (e *Engine) PauseTotalSeconds() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.pausedUntil.After(e.nowFunc()) {
		return int(e.pauseTotal.Seconds())
	}
	return 0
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

	// Bypass if globally paused or client profile disables blocking ("Off" / BypassBlocking).
	if e.pausedUntil.After(now) || (profile != nil && (profile.BypassBlocking || strings.EqualFold(profile.Profile, "Off"))) {
		return Decision{Action: ActionAllow, Reason: "bypassed"}
	}

	// Per-device full bedtime lock (when a client schedule is active with no service subset specified).
	if profile != nil {
		for _, sc := range profile.Schedules {
			if sc.Enabled && len(sc.Services) == 0 && isWithinSchedule(now, sc.Start, sc.End) {
				return Decision{Action: ActionBlock, Reason: "bedtime-schedule", Rule: sc.Name, Source: profile.Name}
			}
		}
	}

	// 2. Important block rules ($important) override allowlists.
	if ent, ok := matchSuffixMap(dom, e.importantBlock); ok {
		return Decision{Action: ActionBlock, Reason: "important-rule", Rule: ent.rule, Source: ent.source}
	}

	// 2b. Per-App Bypass domains.
	if appName, ok := matchAppBypass(dom, e.appBypassDomains); ok {
		return Decision{Action: ActionAllow, Reason: "app-bypass", Rule: dom, Source: appName}
	}

	// 3. Explicit allowlist exceptions (@@||domain^).
	if ent, ok := matchSuffixMap(dom, e.allowed); ok {
		return Decision{Action: ActionAllow, Reason: "allowlist", Rule: ent.rule, Source: ent.source}
	}

	// 4. Service blockers (global + client + strictness profile + active schedules).
	if svcID, ok := e.matchBlockedServiceLocked(dom, profile, now); ok {
		return Decision{Action: ActionBlock, Reason: "service-blocked", Rule: "service:" + svcID, Source: "services"}
	}

	// 5. Standard blocklists.
	if ent, ok := matchSuffixMap(dom, e.blocked); ok {
		return Decision{Action: ActionBlock, Reason: "blocklist", Rule: ent.rule, Source: ent.source}
	}

	// 6. SafeSearch enforcement (global or per-client or Kids profile) for search/video engines.
	clientSafe := profile != nil && (profile.SafeSearch || strings.EqualFold(profile.Profile, "Kids"))
	safeSearch := e.globalSafe || clientSafe
	if safeSearch {
		if target, ok := SafeSearchTargets[dom]; ok {
			engKey := SafeSearchEngineByDomain[dom]
			// Individual engine toggles apply to global SafeSearch; when nil/empty, all engines are enforced.
			engineEnabled := true
			if !clientSafe && e.safeSearchEngines != nil && engKey != "" {
				engineEnabled = e.safeSearchEngines[engKey]
			}
			if engineEnabled {
				if engKey == "youtube" && strings.EqualFold(e.youtubeMode, "Moderate") {
					target = "restrictmoderate.youtube.com"
				}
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
		if strings.EqualFold(profile.Profile, "Kids") {
			for _, id := range []string{"adult-content", "online-gambling", "dating-platforms", "vpn-endpoints", "web-proxies", "tor-network", "torrent-p2p"} {
				activeSvcs[id] = true
			}
		} else if strings.EqualFold(profile.Profile, "Strict") {
			for _, id := range []string{"vpn-endpoints", "web-proxies", "tor-network"} {
				activeSvcs[id] = true
			}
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

func matchAppBypass(dom string, m map[string]string) (string, bool) {
	if len(m) == 0 {
		return "", false
	}
	cur := dom
	for {
		if appName, ok := m[cur]; ok {
			return appName, true
		}
		idx := strings.IndexByte(cur, '.')
		if idx < 0 {
			return "", false
		}
		cur = cur[idx+1:]
	}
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
		if idx := strings.Index(rawLine, " #"); idx > 0 {
			rawLine = strings.TrimSpace(rawLine[:idx])
		}
		if strings.Contains(rawLine, "##") || strings.Contains(rawLine, "#@#") {
			continue
		}
		if strings.Contains(rawLine, "$badfilter") {
			continue
		}

		if strings.HasPrefix(rawLine, "@@") {
			dom := extractRuleDomain(strings.TrimPrefix(rawLine, "@@"))
			if dom != "" {
				allowed[dom] = ruleEntry{rule: rawLine, source: source}
			}
			continue
		}

		if strings.Contains(rawLine, "$important") {
			dom := extractRuleDomain(rawLine)
			if dom != "" {
				impBlock[dom] = ruleEntry{rule: rawLine, source: source}
			}
			continue
		}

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

		dom := extractRuleDomain(rawLine)
		if dom != "" {
			blocked[dom] = ruleEntry{rule: rawLine, source: source}
		}
	}
}

func extractRuleDomain(rule string) string {
	s := strings.TrimSpace(rule)
	if idx := strings.IndexByte(s, '$'); idx >= 0 {
		s = s[:idx]
	}
	s = strings.TrimPrefix(s, "||")
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, "|http://")
	s = strings.TrimPrefix(s, "|https://")
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimPrefix(s, "https://")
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
	req.Header.Set("User-Agent", "ShieldDNS/2.1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}
	limited := io.LimitReader(resp.Body, 64*1024*1024)
	data, err := io.ReadAll(limited)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
