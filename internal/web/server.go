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
	"strconv"
	"strings"
	"time"

	"github.com/ruhul-amin-xxl/shielddns/internal/config"
	"github.com/ruhul-amin-xxl/shielddns/internal/dnsmsg"
	"github.com/ruhul-amin-xxl/shielddns/internal/engine"
	"github.com/ruhul-amin-xxl/shielddns/internal/filter"
)

//go:embed ui.html
var uiHTML string

// Server exposes the Web Dashboard, REST API, Prometheus /metrics, and RFC-8484 DoH endpoint.
type Server struct {
	eng     *engine.Engine
	persist bool
}

// NewServer creates a web/DoH HTTP handler wrapper backed by eng.
func NewServer(eng *engine.Engine, persistConfig bool) *Server {
	return &Server{eng: eng, persist: persistConfig}
}

// Handler returns the configured http.Handler (also usable directly with httptest).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Public / DNS endpoints
	mux.HandleFunc("/", s.handleUI)
	mux.HandleFunc("/dns-query", s.handleDoH)
	mux.HandleFunc("/resolve", s.handleJSONResolve)
	mux.HandleFunc("/metrics", s.handleMetrics)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	// Admin API endpoints (optionally protected by adminToken)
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

func (s *Server) handleOverview(w http.ResponseWriter, _ *http.Request) {
	cfg := s.eng.Config()
	pausedUntil := s.eng.Filter().PausedUntil()
	pauseRem := 0
	if !pausedUntil.IsZero() {
		pauseRem = int(time.Until(pausedUntil).Seconds())
		if pauseRem < 0 {
			pauseRem = 0
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"summary":         s.eng.Analytics().Summary(),
		"cache":           s.eng.Cache().Stats(),
		"filter":          s.eng.Filter().Stats(),
		"upstreams":       s.eng.Resolver().Stats(),
		"paused":          pauseRem > 0,
		"pauseRemainingS": pauseRem,
		"security":        cfg.Security,
		"blockMode":       cfg.BlockMode,
		"blockedServices": cfg.BlockedServices,
		"serviceCatalog":  filter.ServiceCatalog,
		"customRules":     cfg.CustomRules,
		"rewrites":        cfg.Rewrites,
		"dnsListen":       cfg.DNSListen,
		"httpListen":      cfg.HTTPListen,
	})
}

func (s *Server) handleQueryLog(w http.ResponseWriter, r *http.Request) {
	search := r.URL.Query().Get("search")
	status := r.URL.Query().Get("status")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 100
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"events": s.eng.Analytics().QueryLog(search, status, limit),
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
		s.eng.Filter().Pause(time.Duration(req.Minutes) * time.Minute)
	}
	writeJSON(w, http.StatusOK, map[string]any{"paused": !s.eng.Filter().PausedUntil().IsZero()})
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
		if r.Method == http.MethodPost {
			for _, existing := range c.CustomRules {
				if existing == rule {
					return nil
				}
			}
			c.CustomRules = append(c.CustomRules, rule)
		} else {
			filtered := make([]string, 0, len(c.CustomRules))
			for _, existing := range c.CustomRules {
				if existing != rule {
					filtered = append(filtered, existing)
				}
			}
			c.CustomRules = filtered
		}
		return nil
	}, s.persist)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"customRules": s.eng.Config().CustomRules})
}

func (s *Server) handleServices(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID      string `json:"id"`
		Blocked bool   `json:"blocked"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	id := strings.ToLower(strings.TrimSpace(req.ID))
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "service id required"})
		return
	}

	err := s.eng.MutateConfig(r.Context(), func(c *config.Config) error {
		set := map[string]bool{}
		for _, cur := range c.BlockedServices {
			set[strings.ToLower(cur)] = true
		}
		if req.Blocked {
			set[id] = true
		} else {
			delete(set, id)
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
	if err := s.eng.ReloadBlocklists(r.Context(), true); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"filter": s.eng.Filter().Stats()})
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

func clientIPFromHTTP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	// Only trust X-Forwarded-For when proxied from loopback to prevent IP spoofing.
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
