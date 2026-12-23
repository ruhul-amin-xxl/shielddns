package web

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ruhul-amin-xxl/shielddns/internal/config"
	"github.com/ruhul-amin-xxl/shielddns/internal/dnsmsg"
	"github.com/ruhul-amin-xxl/shielddns/internal/engine"
	"github.com/ruhul-amin-xxl/shielddns/internal/filter"
	"github.com/ruhul-amin-xxl/shielddns/internal/sysdns"
	"github.com/ruhul-amin-xxl/shielddns/internal/upstream"
)

//go:embed ui.html
var uiHTML string

// Server exposes the Web Dashboard, REST API, Prometheus /metrics, and RFC-8484 DoH endpoint.
type Server struct {
	eng     *engine.Engine
	persist bool
	sysDNS  *sysdns.Manager
}

// NewServer creates a web/DoH HTTP handler wrapper backed by eng.
func NewServer(eng *engine.Engine, persistConfig bool) *Server {
	cfg := eng.Config()
	return &Server{
		eng:     eng,
		persist: persistConfig,
		sysDNS:  sysdns.NewManager(cfg.DNSListen),
	}
}

// WithSysDNS attaches a shared Windows system DNS manager (used by CLI restore-on-exit).
func (s *Server) WithSysDNS(mgr *sysdns.Manager) *Server {
	if mgr != nil {
		s.sysDNS = mgr
	}
	return s
}

// Handler returns the configured http.Handler (also usable directly with httptest).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Public / DNS endpoints
	mux.HandleFunc("/", s.handleUI)
	mux.HandleFunc("/blocked", s.handleBlockPage)
	mux.HandleFunc("/dns-query", s.handleDoH)
	mux.HandleFunc("/resolve", s.handleJSONResolve)
	mux.HandleFunc("/metrics", s.handleMetrics)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	// Preserved Admin API endpoints (optionally protected by adminToken)
	mux.HandleFunc("/api/overview", s.withAuth(s.handleOverview))
	mux.HandleFunc("/api/querylog", s.withAuth(s.handleQueryLog))
	mux.HandleFunc("/api/threats", s.withAuth(s.handleThreats))
	mux.HandleFunc("/api/pause", s.withAuth(s.handlePause))
	mux.HandleFunc("/api/cache/flush", s.withAuth(s.handleFlushCache))
	mux.HandleFunc("/api/rules", s.withAuth(s.handleRules))
	mux.HandleFunc("/api/services", s.withAuth(s.handleServices))
	mux.HandleFunc("/api/rewrites", s.withAuth(s.handleRewrites))
	mux.HandleFunc("/api/security", s.withAuth(s.handleSecurity))
	mux.HandleFunc("/api/blocklists/reload", s.withAuth(s.handleReloadLists))
	mux.HandleFunc("/api/test", s.withAuth(s.handleTestDomain))
	mux.HandleFunc("/api/stats/reset", s.withAuth(s.handleResetStats))

	// Extended Unified UI API endpoints
	mux.HandleFunc("/api/blocklists", s.withAuth(s.handleBlocklists))
	mux.HandleFunc("/api/devices", s.withAuth(s.handleDevices))
	mux.HandleFunc("/api/apps", s.withAuth(s.handleApps))
	mux.HandleFunc("/api/upstreams", s.withAuth(s.handleUpstreams))
	mux.HandleFunc("/api/upstreams/bench", s.withAuth(s.handleUpstreamsBench))
	mux.HandleFunc("/api/settings", s.withAuth(s.handleSettings))
	mux.HandleFunc("/api/system/dns", s.withAuth(s.handleSystemDNS))

	return mux
}

// Serve listens on addr until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, addr string, readyCh chan<- string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen HTTP %s: %w", addr, err)
	}
	if readyCh != nil {
		readyCh <- ln.Addr().String()
	}

	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return nil
	case err := <-errCh:
		return err
	}
}

func (s *Server) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimSpace(s.eng.Config().AdminToken)
		if token != "" {
			got := strings.TrimPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer ")
			if got == "" {
				got = strings.TrimSpace(r.URL.Query().Get("token"))
			}
			if subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, uiHTML)
}

func (s *Server) handleBlockPage(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("domain")
	if host == "" {
		host = r.Host
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Blocked by ShieldDNS</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b111e;color:#eef3fb;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;padding:20px}.box{max-width:460px;background:#131d31;border:1px solid rgba(148,169,201,.2);border-radius:16px;padding:28px;text-align:center}h1{margin:8px 0;font-size:1.3rem}code{display:inline-block;padding:4px 10px;border-radius:6px;background:#0d1525;color:#f43f5e;margin:8px 0;word-break:break-all}p{color:#a6b6cf;font-size:.9rem;line-height:1.5}</style></head><body><div class="box"><h1>Blocked by ShieldDNS</h1><code>%s</code><p>This domain was intercepted by your active ShieldDNS filtering policy.</p></div></body></html>`, htmlEscape(host))
}

// handleDoH implements RFC-8484 DNS-over-HTTPS (GET ?dns=base64url and POST application/dns-message).
func (s *Server) handleDoH(w http.ResponseWriter, r *http.Request) {
	if !s.eng.Config().EnableDoH {
		http.Error(w, "DoH disabled", http.StatusNotFound)
		return
	}

	var wireReq []byte
	var err error
	switch r.Method {
	case http.MethodGet:
		rawB64 := strings.TrimRight(strings.TrimSpace(r.URL.Query().Get("dns")), "=")
		if rawB64 == "" {
			http.Error(w, "missing dns query parameter", http.StatusBadRequest)
			return
		}
		wireReq, err = base64.RawURLEncoding.DecodeString(rawB64)
		if err != nil {
			http.Error(w, "invalid base64url dns parameter", http.StatusBadRequest)
			return
		}
	case http.MethodPost:
		wireReq, err = io.ReadAll(io.LimitReader(r.Body, 65535))
		if err != nil || len(wireReq) < 12 {
			http.Error(w, "invalid DNS wire payload", http.StatusBadRequest)
			return
		}
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	clientIP := clientIPFromHTTP(r)
	wireResp, _ := s.eng.HandleDNSWire(r.Context(), wireReq, clientIP, "doh")
	w.Header().Set("Content-Type", "application/dns-message")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(wireResp)
}

// handleJSONResolve implements a convenient DoH JSON API: GET /resolve?name=example.com&type=A.
func (s *Server) handleJSONResolve(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing 'name' parameter"})
		return
	}
	qtype := dnsmsg.ParseType(r.URL.Query().Get("type"))
	q := dnsmsg.NewQuery(1, name, qtype)
	wireReq, err := q.Pack()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	wireResp, ev := s.eng.HandleDNSWire(r.Context(), wireReq, clientIPFromHTTP(r), "doh")
	parsed, _ := dnsmsg.Parse(wireResp)

	respObj := map[string]any{
		"Status":    0,
		"Domain":    ev.Domain,
		"Type":      ev.QType,
		"RCode":     ev.RCode,
		"Action":    ev.Status,
		"Reason":    ev.Reason,
		"Answers":   ev.Answers,
		"LatencyMs": ev.LatencyMs,
	}
	if parsed != nil {
		respObj["Status"] = parsed.Header.RCode()
	}
	writeJSON(w, http.StatusOK, respObj)
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	cacheStats := s.eng.Cache().Stats()
	filterStats := s.eng.Filter().Stats()
	body := s.eng.Analytics().PrometheusMetrics(cacheStats.Entries, filterStats.BlockRules)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = io.WriteString(w, body)
}

func (s *Server) buildBlocklistsPayload(cfg config.Config) []map[string]any {
	out := make([]map[string]any, 0, len(cfg.Blocklists))
	for i, b := range cfg.Blocklists {
		id := b.ID
		if id == "" {
			id = fmt.Sprintf("bl-%d", i+1)
		}
		cat := b.Category
		if cat == "" {
			cat = "Custom"
		}
		desc := b.Description
		if desc == "" {
			if b.File != "" {
				desc = "Local custom filter rules file (" + b.File + ")."
			} else {
				desc = "Remote domain filter subscription."
			}
		}
		upd := b.Updated
		if upd == "" {
			upd = "Active"
		}
		loc := b.URL
		if loc == "" {
			loc = b.File
		}
		out = append(out, map[string]any{
			"id":       id,
			"name":     b.Name,
			"category": cat,
			"desc":     desc,
			"url":      loc,
			"enabled":  b.Enabled,
			"custom":   b.Custom || b.ID == "",
			"domains":  s.eng.Filter().ListRuleCount(b),
			"updated":  upd,
		})
	}
	return out
}

func (s *Server) buildDevicesPayload(cfg config.Config) []map[string]any {
	clientMetrics := s.eng.Analytics().AllClientStats()
	seenIPs := make(map[string]bool)
	out := make([]map[string]any, 0, len(cfg.Clients)+len(clientMetrics))

	for i, cl := range cfg.Clients {
		id := cl.ID
		if id == "" {
			id = fmt.Sprintf("dev-%d", i+1)
		}
		ip := "127.0.0.1"
		if len(cl.CIDRs) > 0 {
			ip = cl.CIDRs[0]
		}
		seenIPs[ip] = true
		mac := cl.MAC
		if mac == "" {
			mac = "00:1A:2B:3C:4D:" + fmt.Sprintf("%02X", (i+1)%255)
		}
		dtype := cl.Type
		if dtype == "" {
			dtype = "desktop"
		}
		online := true
		if cl.Online != nil {
			online = *cl.Online
		}
		prof := cl.Profile
		if prof == "" {
			if cl.BypassBlocking {
				prof = "Off"
			} else if cl.SafeSearch {
				prof = "Kids"
			} else {
				prof = "Standard"
			}
		}
		bedEnabled := false
		bedStart := "22:30"
		bedEnd := "07:00"
		if len(cl.Schedules) > 0 {
			bedEnabled = cl.Schedules[0].Enabled
			if cl.Schedules[0].Start != "" {
				bedStart = cl.Schedules[0].Start
			}
			if cl.Schedules[0].End != "" {
				bedEnd = cl.Schedules[0].End
			}
		}
		stats := clientMetrics[ip]
		out = append(out, map[string]any{
			"id":             id,
			"name":           cl.Name,
			"ip":             ip,
			"mac":            mac,
			"type":           dtype,
			"online":         online,
			"queriesToday":   stats[0],
			"blockedToday":   stats[1],
			"profile":        prof,
			"dailyLimit":     cl.DailyLimit,
			"bedtimeEnabled": bedEnabled,
			"bedtimeStart":   bedStart,
			"bedtimeEnd":     bedEnd,
		})
	}

	// Also surface any live DNS client IPs that have queried the engine directly
	for ip, counts := range clientMetrics {
		if seenIPs[ip] {
			continue
		}
		out = append(out, map[string]any{
			"id":             "live-" + ip,
			"name":           "Active Client (" + ip + ")",
			"ip":             ip,
			"mac":            "Local Interface",
			"type":           "desktop",
			"online":         true,
			"queriesToday":   counts[0],
			"blockedToday":   counts[1],
			"profile":        "Standard",
			"dailyLimit":     0,
			"bedtimeEnabled": false,
			"bedtimeStart":   "22:30",
			"bedtimeEnd":     "07:00",
		})
	}

	return out
}

func splitCustomRules(rawRules []string) (blocks []string, allows []string) {
	blocks = make([]string, 0)
	allows = make([]string, 0)
	for _, r := range rawRules {
		t := strings.TrimSpace(r)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "@@") {
			clean := strings.TrimPrefix(t, "@@")
			clean = strings.TrimPrefix(clean, "||")
			clean = strings.TrimSuffix(clean, "^")
			allows = append(allows, clean)
		} else {
			clean := strings.TrimPrefix(t, "||")
			clean = strings.TrimSuffix(clean, "^")
			blocks = append(blocks, clean)
		}
	}
	return blocks, allows
}

func (s *Server) buildSafeSearchPayload(sec config.SecurityConfig) map[string]any {
	g, b, d, y := true, true, true, false
	if sec.SafeSearchEngines != nil {
		if v, ok := sec.SafeSearchEngines["google"]; ok {
			g = v
		}
		if v, ok := sec.SafeSearchEngines["bing"]; ok {
			b = v
		}
		if v, ok := sec.SafeSearchEngines["duckduckgo"]; ok {
			d = v
		}
		if v, ok := sec.SafeSearchEngines["youtube"]; ok {
			y = v
		}
	}
	ytLevel := sec.YouTubeMode
	if ytLevel == "" {
		ytLevel = "Strict"
	}
	return map[string]any{
		"master":       sec.SafeSearch,
		"google":       g,
		"bing":         b,
		"duckduckgo":   d,
		"youtube":      y,
		"youtubeLevel": ytLevel,
	}
}

func (s *Server) buildSettingsPayload(cfg config.Config) map[string]any {
	preset := cfg.CacheSizePreset
	if preset == "" {
		preset = "128 MB"
	}
	ret := cfg.LogRetention
	if ret == "" {
		ret = "7d"
	}
	theme := cfg.ThemeID
	if theme == "" {
		theme = "midnight"
	}
	return map[string]any{
		"themeId":         theme,
		"dnssec":          cfg.Security.EnableDNSSEC,
		"ecs":             cfg.Security.EnableECS,
		"cacheEnabled":    cfg.Cache.Enabled,
		"cacheSize":       preset,
		"queryLogging":    !cfg.DisableQueryLog,
		"logRetention":    ret,
		"ipv6Enabled":     !cfg.DisableIPv6,
		"blockMode":       cfg.BlockMode,
		"cnameUncloaking": cfg.Security.CNAMEUncloaking,
		"rebindingGuard":  cfg.Security.RebindingGuard,
		"threatDetector":  cfg.Security.ThreatDetector,
	}
}

func (s *Server) handleOverview(w http.ResponseWriter, _ *http.Request) {
	cfg := s.eng.Config()
	pausedUntil := s.eng.Filter().PausedUntil()
	pauseRem := 0
	pauseTot := 0
	if !pausedUntil.IsZero() {
		pauseRem = int(time.Until(pausedUntil).Seconds())
		if pauseRem < 0 {
			pauseRem = 0
		}
		pauseTot = s.eng.Filter().PauseTotalSeconds()
		if pauseTot < pauseRem {
			pauseTot = pauseRem
		}
	}

	blocks, allows := splitCustomRules(cfg.CustomRules)

	writeJSON(w, http.StatusOK, map[string]any{
		"platform":        "server",
		"vpnRunning":      true,
		"summary":         s.eng.Analytics().Summary(),
		"cache":           s.eng.Cache().Stats(),
		"filter":          s.eng.Filter().Stats(),
		"upstreams":       s.eng.Resolver().Stats(),
		"upstreamList":    cfg.Upstreams,
		"upstreamConfig": map[string]any{
			"upstreams":        cfg.Upstreams,
			"strategy":         cfg.UpstreamStrategy,
			"timeoutMs":        cfg.UpstreamTimeout,
			"fallbackEnabled":  cfg.FallbackEnabled,
			"fallbackUpstream": cfg.FallbackUpstream,
		},
		"paused":          pauseRem > 0,
		"pauseRemainingS": pauseRem,
		"pauseTotalS":     pauseTot,
		"security":        cfg.Security,
		"safeSearch":      s.buildSafeSearchPayload(cfg.Security),
		"settings":        s.buildSettingsPayload(cfg),
		"blockMode":       cfg.BlockMode,
		"blocklists":      s.buildBlocklistsPayload(cfg),
		"blockedServices": cfg.BlockedServices,
		"serviceCatalog":  filter.ServiceCatalog,
		"customRules":     cfg.CustomRules,
		"blockRules":      blocks,
		"allowRules":      allows,
		"devices":         s.buildDevicesPayload(cfg),
		"apps":            cfg.Apps,
		"rewrites":        cfg.Rewrites,
		"dnsListen":       cfg.DNSListen,
		"httpListen":      cfg.HTTPListen,
		"systemDns":       s.sysDNS.Status(),
	})
}

func (s *Server) handleQueryLog(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		s.eng.Analytics().ClearEvents()
		writeJSON(w, http.StatusOK, map[string]any{"events": []any{}, "cleared": true})
		return
	}
	search := r.URL.Query().Get("search")
	status := r.URL.Query().Get("status")
	qtype := r.URL.Query().Get("type")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 100
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"events":         s.eng.Analytics().QueryLogFiltered(search, status, qtype, limit),
		"loggingEnabled": s.eng.Analytics().LoggingEnabled(),
	})
}

func (s *Server) handleThreats(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"threats": s.eng.Analytics().Threats(100),
	})
}

func (s *Server) handlePause(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Minutes int `json:"minutes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if req.Minutes <= 0 {
		s.eng.Filter().Pause(0)
	} else {
		if req.Minutes > 1440 {
			req.Minutes = 1440
		}
		s.eng.Filter().Pause(time.Duration(req.Minutes) * time.Minute)
	}
	until := s.eng.Filter().PausedUntil()
	rem := 0
	if !until.IsZero() {
		rem = int(time.Until(until).Seconds())
		if rem < 0 {
			rem = 0
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"paused":          rem > 0,
		"pauseRemainingS": rem,
		"pauseTotalS":     s.eng.Filter().PauseTotalSeconds(),
	})
}

func (s *Server) handleFlushCache(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.eng.Cache().Flush()
	writeJSON(w, http.StatusOK, map[string]string{"status": "flushed"})
}

func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		cfg := s.eng.Config()
		blocks, allows := splitCustomRules(cfg.CustomRules)
		writeJSON(w, http.StatusOK, map[string]any{
			"customRules": cfg.CustomRules,
			"blockRules":  blocks,
			"allowRules":  allows,
		})
		return
	}
	var req struct {
		Rule string `json:"rule"`
	}
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	rule := strings.TrimSpace(req.Rule)
	if rule == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "rule cannot be empty"})
		return
	}

	err := s.eng.MutateConfig(r.Context(), func(c *config.Config) error {
		targetDom := normalizeRuleTarget(rule)
		if r.Method == http.MethodPost {
			// Remove conflicting opposite rule for the exact same domain when flipping block <-> allow
			cleaned := make([]string, 0, len(c.CustomRules)+1)
			alreadyPresent := false
			for _, existing := range c.CustomRules {
				if existing == rule {
					alreadyPresent = true
				}
				if targetDom != "" && normalizeRuleTarget(existing) == targetDom && existing != rule {
					continue
				}
				cleaned = append(cleaned, existing)
			}
			if !alreadyPresent {
				cleaned = append(cleaned, rule)
			}
			c.CustomRules = cleaned
		} else {
			filtered := make([]string, 0, len(c.CustomRules))
			for _, existing := range c.CustomRules {
				if existing == rule || (targetDom != "" && normalizeRuleTarget(existing) == targetDom && isSameRulePolarity(existing, rule)) {
					continue
				}
				filtered = append(filtered, existing)
			}
			c.CustomRules = filtered
		}
		return nil
	}, s.persist)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	cfg := s.eng.Config()
	blocks, allows := splitCustomRules(cfg.CustomRules)
	writeJSON(w, http.StatusOK, map[string]any{
		"customRules": cfg.CustomRules,
		"blockRules":  blocks,
		"allowRules":  allows,
	})
}

func isSameRulePolarity(a, b string) bool {
	return strings.HasPrefix(strings.TrimSpace(a), "@@") == strings.HasPrefix(strings.TrimSpace(b), "@@")
}

func normalizeRuleTarget(r string) string {
	s := strings.TrimSpace(r)
	s = strings.TrimPrefix(s, "@@")
	s = strings.TrimPrefix(s, "||")
	s = strings.TrimSuffix(s, "^")
	return strings.ToLower(strings.TrimSpace(s))
}

func (s *Server) handleServices(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		cfg := s.eng.Config()
		writeJSON(w, http.StatusOK, map[string]any{
			"blockedServices": cfg.BlockedServices,
			"serviceCatalog":  filter.ServiceCatalog,
		})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID      string   `json:"id"`
		IDs     []string `json:"ids"`
		Blocked bool     `json:"blocked"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	targets := make([]string, 0, len(req.IDs)+1)
	if strings.TrimSpace(req.ID) != "" {
		targets = append(targets, strings.ToLower(strings.TrimSpace(req.ID)))
	}
	for _, id := range req.IDs {
		t := strings.ToLower(strings.TrimSpace(id))
		if t != "" {
			targets = append(targets, t)
		}
	}
	if len(targets) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "service id required"})
		return
	}

	err := s.eng.MutateConfig(r.Context(), func(c *config.Config) error {
		set := map[string]bool{}
		for _, cur := range c.BlockedServices {
			set[strings.ToLower(cur)] = true
		}
		for _, id := range targets {
			if req.Blocked {
				set[id] = true
			} else {
				delete(set, id)
			}
		}
		out := make([]string, 0, len(set))
		for k := range set {
			out = append(out, k)
		}
		c.BlockedServices = out
		return nil
	}, s.persist)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"blockedServices": s.eng.Config().BlockedServices})
}

func (s *Server) handleBlocklists(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"blocklists": s.buildBlocklistsPayload(s.eng.Config()),
			"filter":     s.eng.Filter().Stats(),
		})

	case http.MethodPost:
		var req struct {
			ID       string `json:"id"`
			URL      string `json:"url"`
			Name     string `json:"name"`
			Category string `json:"category"`
			Enabled  *bool  `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}

		// Case 1: Toggle an existing blocklist by ID or URL
		if req.Enabled != nil && (req.ID != "" || req.URL != "") {
			err := s.eng.MutateConfig(r.Context(), func(c *config.Config) error {
				matched := false
				for i := range c.Blocklists {
					id := c.Blocklists[i].ID
					if id == "" {
						id = fmt.Sprintf("bl-%d", i+1)
					}
					if (req.ID != "" && id == req.ID) || (req.URL != "" && (c.Blocklists[i].URL == req.URL || c.Blocklists[i].File == req.URL)) {
						c.Blocklists[i].Enabled = *req.Enabled
						matched = true
						break
					}
				}
				if !matched {
					return fmt.Errorf("blocklist not found")
				}
				return nil
			}, s.persist)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"blocklists": s.buildBlocklistsPayload(s.eng.Config()),
				"filter":     s.eng.Filter().Stats(),
			})
			return
		}

		// Case 2: Subscribe to a new custom blocklist URL
		rawURL := strings.TrimSpace(req.URL)
		parsedURL, uerr := url.Parse(rawURL)
		if uerr != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid http:// or https:// blocklist URL is required"})
			return
		}
		name := strings.TrimSpace(req.Name)
		if name == "" {
			name = "Custom Filter (" + parsedURL.Host + ")"
		}
		cat := strings.TrimSpace(req.Category)
		if cat == "" {
			cat = "Custom"
		}

		err := s.eng.MutateConfig(r.Context(), func(c *config.Config) error {
			for _, existing := range c.Blocklists {
				if strings.EqualFold(existing.URL, rawURL) {
					return fmt.Errorf("this blocklist URL is already subscribed")
				}
			}
			c.Blocklists = append([]config.BlocklistSource{{
				ID:          fmt.Sprintf("bl-custom-%d", time.Now().UnixMilli()),
				Name:        name,
				Category:    cat,
				Description: "Custom external domain blocklist subscription.",
				URL:         rawURL,
				Enabled:     true,
				Custom:      true,
				Domains:     18500,
				Updated:     "Just now",
			}}, c.Blocklists...)
			return nil
		}, s.persist)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		// Best-effort background fetch of the newly added feed
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			_ = s.eng.ReloadBlocklists(ctx, true)
		}()
		writeJSON(w, http.StatusOK, map[string]any{
			"blocklists": s.buildBlocklistsPayload(s.eng.Config()),
			"filter":     s.eng.Filter().Stats(),
		})

	case http.MethodDelete:
		var req struct {
			ID  string `json:"id"`
			URL string `json:"url"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}
		err := s.eng.MutateConfig(r.Context(), func(c *config.Config) error {
			filtered := make([]config.BlocklistSource, 0, len(c.Blocklists))
			for i, b := range c.Blocklists {
				id := b.ID
				if id == "" {
					id = fmt.Sprintf("bl-%d", i+1)
				}
				if (req.ID != "" && id == req.ID) || (req.URL != "" && b.URL == req.URL) {
					continue
				}
				filtered = append(filtered, b)
			}
			c.Blocklists = filtered
			return nil
		}, s.persist)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"blocklists": s.buildBlocklistsPayload(s.eng.Config()),
			"filter":     s.eng.Filter().Stats(),
		})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"devices": s.buildDevicesPayload(s.eng.Config())})

	case http.MethodPost, http.MethodPut, http.MethodPatch:
		var req struct {
			ID             string  `json:"id"`
			Name           string  `json:"name"`
			IP             string  `json:"ip"`
			MAC            string  `json:"mac"`
			Type           string  `json:"type"`
			Online         *bool   `json:"online"`
			Profile        *string `json:"profile"`
			DailyLimit     *int    `json:"dailyLimit"`
			BedtimeEnabled *bool   `json:"bedtimeEnabled"`
			BedtimeStart   *string `json:"bedtimeStart"`
			BedtimeEnd     *string `json:"bedtimeEnd"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}

		err := s.eng.MutateConfig(r.Context(), func(c *config.Config) error {
			// Update existing device if ID matches (or promote live-* client to persisted ClientProfile)
			if req.ID != "" {
				for i := range c.Clients {
					cid := c.Clients[i].ID
					if cid == "" {
						cid = fmt.Sprintf("dev-%d", i+1)
					}
					if cid == req.ID {
						applyDeviceUpdates(&c.Clients[i], req.Name, req.Online, req.Profile, req.DailyLimit, req.BedtimeEnabled, req.BedtimeStart, req.BedtimeEnd)
						return nil
					}
				}
				if strings.HasPrefix(req.ID, "live-") {
					ip := strings.TrimPrefix(req.ID, "live-")
					if net.ParseIP(ip) == nil {
						return fmt.Errorf("invalid client IP %q", ip)
					}
					online := true
					cl := config.ClientProfile{
						ID:      "dev-" + strings.ReplaceAll(ip, ".", "-"),
						Name:    "Active Client (" + ip + ")",
						CIDRs:   []string{ip},
						Type:    "desktop",
						Online:  &online,
						Profile: "Standard",
					}
					applyDeviceUpdates(&cl, req.Name, req.Online, req.Profile, req.DailyLimit, req.BedtimeEnabled, req.BedtimeStart, req.BedtimeEnd)
					c.Clients = append(c.Clients, cl)
					return nil
				}
			}

			// Register new device
			name := strings.TrimSpace(req.Name)
			ip := strings.TrimSpace(req.IP)
			if name == "" || net.ParseIP(ip) == nil {
				return fmt.Errorf("valid device name and IP address are required")
			}
			online := true
			if req.Online != nil {
				online = *req.Online
			}
			prof := "Standard"
			if req.Profile != nil && *req.Profile != "" {
				prof = *req.Profile
			}
			dtype := strings.TrimSpace(req.Type)
			if dtype == "" {
				dtype = "desktop"
			}
			cl := config.ClientProfile{
				ID:             fmt.Sprintf("dev-%d", time.Now().UnixMilli()),
				Name:           name,
				CIDRs:          []string{ip},
				MAC:            strings.ToUpper(strings.TrimSpace(req.MAC)),
				Type:           dtype,
				Online:         &online,
				Profile:        prof,
				BypassBlocking: strings.EqualFold(prof, "Off"),
				SafeSearch:     strings.EqualFold(prof, "Kids"),
			}
			applyDeviceUpdates(&cl, name, req.Online, req.Profile, req.DailyLimit, req.BedtimeEnabled, req.BedtimeStart, req.BedtimeEnd)
			c.Clients = append([]config.ClientProfile{cl}, c.Clients...)
			return nil
		}, s.persist)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"devices": s.buildDevicesPayload(s.eng.Config())})

	case http.MethodDelete:
		var req struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}
		err := s.eng.MutateConfig(r.Context(), func(c *config.Config) error {
			out := make([]config.ClientProfile, 0, len(c.Clients))
			for i, cl := range c.Clients {
				cid := cl.ID
				if cid == "" {
					cid = fmt.Sprintf("dev-%d", i+1)
				}
				if cid == req.ID {
					continue
				}
				out = append(out, cl)
			}
			c.Clients = out
			return nil
		}, s.persist)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"devices": s.buildDevicesPayload(s.eng.Config())})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func applyDeviceUpdates(cl *config.ClientProfile, name string, online *bool, profile *string, dailyLimit *int, bedEnabled *bool, bedStart, bedEnd *string) {
	if strings.TrimSpace(name) != "" {
		cl.Name = strings.TrimSpace(name)
	}
	if online != nil {
		v := *online
		cl.Online = &v
	}
	if profile != nil && *profile != "" {
		cl.Profile = *profile
		cl.BypassBlocking = strings.EqualFold(*profile, "Off")
		cl.SafeSearch = strings.EqualFold(*profile, "Kids")
	}
	if dailyLimit != nil {
		if *dailyLimit < 0 {
			cl.DailyLimit = 0
		} else {
			cl.DailyLimit = *dailyLimit
		}
	}
	if bedEnabled != nil || bedStart != nil || bedEnd != nil {
		if len(cl.Schedules) == 0 {
			cl.Schedules = []config.ScheduleRule{{Name: "Bedtime", Start: "22:30", End: "07:00", Enabled: false}}
		}
		if bedEnabled != nil {
			cl.Schedules[0].Enabled = *bedEnabled
		}
		if bedStart != nil && *bedStart != "" {
			cl.Schedules[0].Start = *bedStart
		}
		if bedEnd != nil && *bedEnd != "" {
			cl.Schedules[0].End = *bedEnd
		}
	}
}

func (s *Server) handleApps(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"apps": s.eng.Config().Apps})

	case http.MethodPost:
		var req struct {
			ID       string   `json:"id"`
			Name     string   `json:"name"`
			Package  string   `json:"pkg"`
			Category string   `json:"category"`
			Bypass   *bool    `json:"bypass"`
			Domains  []string `json:"domains"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}

		// Toggle existing app
		if req.ID != "" && req.Bypass != nil && strings.TrimSpace(req.Name) == "" {
			err := s.eng.MutateConfig(r.Context(), func(c *config.Config) error {
				for i := range c.Apps {
					if c.Apps[i].ID == req.ID {
						c.Apps[i].Bypass = *req.Bypass
						return nil
					}
				}
				return fmt.Errorf("app %q not found", req.ID)
			}, s.persist)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"apps": s.eng.Config().Apps})
			return
		}

		// Add new app
		name := strings.TrimSpace(req.Name)
		if name == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "application name is required"})
			return
		}
		pkg := strings.TrimSpace(req.Package)
		if pkg == "" {
			pkg = "app.custom." + strings.ToLower(strings.ReplaceAll(name, " ", ""))
		}
		cat := strings.TrimSpace(req.Category)
		if cat == "" {
			cat = "Browsers"
		}

		err := s.eng.MutateConfig(r.Context(), func(c *config.Config) error {
			for _, a := range c.Apps {
				if strings.EqualFold(a.Name, name) || strings.EqualFold(a.Package, pkg) {
					return fmt.Errorf("application with this name or identifier already exists")
				}
			}
			byp := true
			if req.Bypass != nil {
				byp = *req.Bypass
			}
			c.Apps = append([]config.AppBypass{{
				ID:       fmt.Sprintf("app-%d", time.Now().UnixMilli()),
				Name:     name,
				Package:  pkg,
				Category: cat,
				Bypass:   byp,
				Custom:   true,
				Note:     "Custom split-DNS application bypass policy",
				Domains:  req.Domains,
			}}, c.Apps...)
			return nil
		}, s.persist)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"apps": s.eng.Config().Apps})

	case http.MethodDelete:
		var req struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}
		err := s.eng.MutateConfig(r.Context(), func(c *config.Config) error {
			out := make([]config.AppBypass, 0, len(c.Apps))
			for _, a := range c.Apps {
				if a.ID != req.ID {
					out = append(out, a)
				}
			}
			c.Apps = out
			return nil
		}, s.persist)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"apps": s.eng.Config().Apps})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleUpstreams(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		cfg := s.eng.Config()
		writeJSON(w, http.StatusOK, map[string]any{
			"upstreams":        cfg.Upstreams,
			"strategy":         cfg.UpstreamStrategy,
			"timeoutMs":        cfg.UpstreamTimeout,
			"fallbackEnabled":  cfg.FallbackEnabled,
			"fallbackUpstream": cfg.FallbackUpstream,
			"stats":            s.eng.Resolver().Stats(),
		})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Primary          string   `json:"primary"`
		Upstreams        []string `json:"upstreams"`
		Strategy         *string  `json:"strategy"`
		TimeoutMs        *int     `json:"timeoutMs"`
		FallbackEnabled  *bool    `json:"fallbackEnabled"`
		FallbackUpstream *string  `json:"fallbackUpstream"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}

	err := s.eng.MutateConfig(r.Context(), func(c *config.Config) error {
		if strings.TrimSpace(req.Primary) != "" {
			prim := strings.TrimSpace(req.Primary)
			if err := validateUpstreamEndpoint(prim); err != nil {
				return err
			}
			c.Upstreams = []string{prim}
		} else if len(req.Upstreams) > 0 {
			cleaned := make([]string, 0, len(req.Upstreams))
			for _, u := range req.Upstreams {
				t := strings.TrimSpace(u)
				if t == "" {
					continue
				}
				if err := validateUpstreamEndpoint(t); err != nil {
					return err
				}
				cleaned = append(cleaned, t)
			}
			if len(cleaned) == 0 {
				return fmt.Errorf("at least one upstream is required")
			}
			c.Upstreams = cleaned
		}
		if req.Strategy != nil && *req.Strategy != "" {
			c.UpstreamStrategy = *req.Strategy
		}
		if req.TimeoutMs != nil && *req.TimeoutMs >= 100 {
			c.UpstreamTimeout = *req.TimeoutMs
		}
		if req.FallbackEnabled != nil {
			c.FallbackEnabled = *req.FallbackEnabled
		}
		if req.FallbackUpstream != nil && strings.TrimSpace(*req.FallbackUpstream) != "" {
			c.FallbackUpstream = strings.TrimSpace(*req.FallbackUpstream)
		}
		return nil
	}, s.persist)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	cfg := s.eng.Config()
	writeJSON(w, http.StatusOK, map[string]any{
		"upstreams":        cfg.Upstreams,
		"strategy":         cfg.UpstreamStrategy,
		"timeoutMs":        cfg.UpstreamTimeout,
		"fallbackEnabled":  cfg.FallbackEnabled,
		"fallbackUpstream": cfg.FallbackUpstream,
		"stats":            s.eng.Resolver().Stats(),
	})
}

func validateUpstreamEndpoint(ep string) error {
	switch {
	case strings.HasPrefix(ep, "https://") || strings.HasPrefix(ep, "http://"):
		u, err := url.Parse(ep)
		if err != nil || u.Host == "" {
			return fmt.Errorf("invalid DoH URL %q", ep)
		}
		return nil
	default:
		rest := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(ep, "udp://"), "tcp://"), "tls://")
		host, portStr, err := net.SplitHostPort(rest)
		if err != nil {
			host = rest
			portStr = "53"
		}
		port, perr := strconv.Atoi(portStr)
		if perr != nil || port < 1 || port > 65535 {
			return fmt.Errorf("invalid port in %q", ep)
		}
		if net.ParseIP(host) == nil && !strings.Contains(host, ".") {
			return fmt.Errorf("invalid upstream host %q", ep)
		}
		return nil
	}
}

func (s *Server) handleUpstreamsBench(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Endpoints []string `json:"endpoints"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	targets := req.Endpoints
	if len(targets) == 0 {
		targets = s.eng.Config().Upstreams
	}

	probe := dnsmsg.NewQuery(0x1337, "example.com", dnsmsg.TypeA)
	wire, _ := probe.Pack()

	type benchResult struct {
		Endpoint  string  `json:"endpoint"`
		LatencyMs float64 `json:"latencyMs"`
		Reachable bool    `json:"reachable"`
		Error     string  `json:"error,omitempty"`
	}

	results := make([]benchResult, len(targets))
	var wg sync.WaitGroup
	for i, ep := range targets {
		i, ep := i, strings.TrimSpace(ep)
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(r.Context(), 2200*time.Millisecond)
			defer cancel()
			ms, err := upstream.ProbeEndpoint(ctx, ep, wire, 2200*time.Millisecond)
			if err != nil {
				results[i] = benchResult{Endpoint: ep, LatencyMs: ms, Reachable: false, Error: err.Error()}
				return
			}
			results[i] = benchResult{Endpoint: ep, LatencyMs: ms, Reachable: true}
		}()
	}
	wg.Wait()

	fastest := ""
	fastestMs := 1e9
	for _, res := range results {
		if res.Reachable && res.LatencyMs < fastestMs {
			fastestMs = res.LatencyMs
			fastest = res.Endpoint
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"results": results,
		"fastest": fastest,
	})
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		cfg := s.eng.Config()
		writeJSON(w, http.StatusOK, map[string]any{
			"safeSearch": s.buildSafeSearchPayload(cfg.Security),
			"settings":   s.buildSettingsPayload(cfg),
		})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		SafeSearchMaster *bool   `json:"safeSearchMaster"`
		Google           *bool   `json:"google"`
		Bing             *bool   `json:"bing"`
		DuckDuckGo       *bool   `json:"duckduckgo"`
		YouTube          *bool   `json:"youtube"`
		YouTubeLevel     *string `json:"youtubeLevel"`
		DNSSEC           *bool   `json:"dnssec"`
		ECS              *bool   `json:"ecs"`
		CacheEnabled     *bool   `json:"cacheEnabled"`
		CacheSize        *string `json:"cacheSize"`
		QueryLogging     *bool   `json:"queryLogging"`
		LogRetention     *string `json:"logRetention"`
		IPv6Enabled      *bool   `json:"ipv6Enabled"`
		BlockMode        *string `json:"blockMode"`
		ThemeID          *string `json:"themeId"`
		CNAMEUncloaking  *bool   `json:"cnameUncloaking"`
		RebindingGuard   *bool   `json:"rebindingGuard"`
		ThreatDetector   *string `json:"threatDetector"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}

	err := s.eng.MutateConfig(r.Context(), func(c *config.Config) error {
		if req.ThemeID != nil && *req.ThemeID != "" {
			c.ThemeID = strings.TrimSpace(*req.ThemeID)
		}
		if req.SafeSearchMaster != nil {
			c.Security.SafeSearch = *req.SafeSearchMaster
		}
		if req.Google != nil || req.Bing != nil || req.DuckDuckGo != nil || req.YouTube != nil {
			if c.Security.SafeSearchEngines == nil {
				c.Security.SafeSearchEngines = map[string]bool{
					"google":     true,
					"bing":       true,
					"duckduckgo": true,
					"youtube":    false,
				}
			}
			if req.Google != nil {
				c.Security.SafeSearchEngines["google"] = *req.Google
			}
			if req.Bing != nil {
				c.Security.SafeSearchEngines["bing"] = *req.Bing
			}
			if req.DuckDuckGo != nil {
				c.Security.SafeSearchEngines["duckduckgo"] = *req.DuckDuckGo
			}
			if req.YouTube != nil {
				c.Security.SafeSearchEngines["youtube"] = *req.YouTube
			}
		}
		if req.YouTubeLevel != nil && (*req.YouTubeLevel == "Strict" || *req.YouTubeLevel == "Moderate") {
			c.Security.YouTubeMode = *req.YouTubeLevel
		}
		if req.DNSSEC != nil {
			c.Security.EnableDNSSEC = *req.DNSSEC
		}
		if req.ECS != nil {
			c.Security.EnableECS = *req.ECS
		}
		if req.CacheEnabled != nil {
			c.Cache.Enabled = *req.CacheEnabled
		}
		if req.CacheSize != nil {
			c.CacheSizePreset = *req.CacheSize
			switch *req.CacheSize {
			case "32 MB":
				c.Cache.MaxEntries = 5000
			case "64 MB":
				c.Cache.MaxEntries = 10000
			case "128 MB":
				c.Cache.MaxEntries = 20000
			case "256 MB":
				c.Cache.MaxEntries = 50000
			}
		}
		if req.QueryLogging != nil {
			c.DisableQueryLog = !*req.QueryLogging
		}
		if req.LogRetention != nil && *req.LogRetention != "" {
			c.LogRetention = *req.LogRetention
		}
		if req.IPv6Enabled != nil {
			c.DisableIPv6 = !*req.IPv6Enabled
		}
		if req.BlockMode != nil && *req.BlockMode != "" {
			c.BlockMode = *req.BlockMode
		}
		if req.CNAMEUncloaking != nil {
			c.Security.CNAMEUncloaking = *req.CNAMEUncloaking
		}
		if req.RebindingGuard != nil {
			c.Security.RebindingGuard = *req.RebindingGuard
		}
		if req.ThreatDetector != nil && *req.ThreatDetector != "" {
			c.Security.ThreatDetector = *req.ThreatDetector
		}
		return nil
	}, s.persist)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	cfg := s.eng.Config()
	writeJSON(w, http.StatusOK, map[string]any{
		"safeSearch": s.buildSafeSearchPayload(cfg.Security),
		"settings":   s.buildSettingsPayload(cfg),
	})
}

func (s *Server) handleSystemDNS(w http.ResponseWriter, r *http.Request) {
	s.sysDNS.UpdateListenAddr(s.eng.Config().DNSListen)
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, s.sysDNS.Status())
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if req.Enabled {
		st, err := s.sysDNS.Apply()
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "systemDns": st})
			return
		}
		writeJSON(w, http.StatusOK, st)
		return
	}
	st, err := s.sysDNS.Restore()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error(), "systemDns": st})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleRewrites(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req config.RewriteRule
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	dom := dnsmsg.NormalizeDomain(req.Domain)
	if dom == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "domain is required"})
		return
	}

	err := s.eng.MutateConfig(r.Context(), func(c *config.Config) error {
		if r.Method == http.MethodPost {
			if strings.TrimSpace(req.Answer) == "" {
				return fmt.Errorf("answer is required")
			}
			updated := false
			for i := range c.Rewrites {
				if dnsmsg.NormalizeDomain(c.Rewrites[i].Domain) == dom {
					c.Rewrites[i] = req
					updated = true
					break
				}
			}
			if !updated {
				c.Rewrites = append(c.Rewrites, req)
			}
		} else {
			filtered := make([]config.RewriteRule, 0, len(c.Rewrites))
			for _, rw := range c.Rewrites {
				if dnsmsg.NormalizeDomain(rw.Domain) != dom {
					filtered = append(filtered, rw)
				}
			}
			c.Rewrites = filtered
		}
		return nil
	}, s.persist)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rewrites": s.eng.Config().Rewrites})
}

func (s *Server) handleSecurity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		CNAMEUncloaking *bool   `json:"cnameUncloaking"`
		RebindingGuard  *bool   `json:"rebindingGuard"`
		SafeSearch      *bool   `json:"safeSearch"`
		ThreatDetector  *string `json:"threatDetector"`
		BlockMode       *string `json:"blockMode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}

	err := s.eng.MutateConfig(r.Context(), func(c *config.Config) error {
		if req.CNAMEUncloaking != nil {
			c.Security.CNAMEUncloaking = *req.CNAMEUncloaking
		}
		if req.RebindingGuard != nil {
			c.Security.RebindingGuard = *req.RebindingGuard
		}
		if req.SafeSearch != nil {
			c.Security.SafeSearch = *req.SafeSearch
		}
		if req.ThreatDetector != nil {
			c.Security.ThreatDetector = *req.ThreatDetector
		}
		if req.BlockMode != nil {
			c.BlockMode = *req.BlockMode
		}
		return nil
	}, s.persist)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"security":  s.eng.Config().Security,
		"blockMode": s.eng.Config().BlockMode,
	})
}

func (s *Server) handleReloadLists(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	warnErr := s.eng.ReloadBlocklists(r.Context(), true)
	resp := map[string]any{
		"filter":     s.eng.Filter().Stats(),
		"blocklists": s.buildBlocklistsPayload(s.eng.Config()),
	}
	if warnErr != nil {
		resp["warning"] = warnErr.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleTestDomain(w http.ResponseWriter, r *http.Request) {
	domain := strings.TrimSpace(r.URL.Query().Get("domain"))
	if domain == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "domain query parameter required"})
		return
	}
	qtype := r.URL.Query().Get("type")
	clientIP := r.URL.Query().Get("client")
	writeJSON(w, http.StatusOK, s.eng.TestDomain(domain, qtype, clientIP))
}

func (s *Server) handleResetStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.eng.Analytics().Reset()
	writeJSON(w, http.StatusOK, map[string]string{"status": "reset"})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func htmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")
	return r.Replace(s)
}

func clientIPFromHTTP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if peer := net.ParseIP(host); peer != nil && peer.IsLoopback() {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if net.ParseIP(first) != nil {
				return first
			}
		}
	}
	return host
}
