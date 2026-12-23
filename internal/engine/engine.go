package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ruhul-amin-xxl/shielddns/internal/analytics"
	"github.com/ruhul-amin-xxl/shielddns/internal/cache"
	"github.com/ruhul-amin-xxl/shielddns/internal/config"
	"github.com/ruhul-amin-xxl/shielddns/internal/dnsmsg"
	"github.com/ruhul-amin-xxl/shielddns/internal/filter"
	"github.com/ruhul-amin-xxl/shielddns/internal/security"
	"github.com/ruhul-amin-xxl/shielddns/internal/upstream"
)

// TestTrace explains exactly how ShieldDNS evaluates a domain without requiring network access.
type TestTrace struct {
	Domain        string                `json:"domain"`
	QType         string                `json:"qtype"`
	ClientIP      string                `json:"clientIp"`
	ClientProfile string                `json:"clientProfile,omitempty"`
	Decision      filter.Decision       `json:"decision"`
	Threat        security.ThreatReport `json:"threat"`
	FinalStatus   analytics.QueryStatus `json:"finalStatus"`
}

// Engine coordinates DNS packet processing, filtering, caching, security shields, and listeners.
type Engine struct {
	mu              sync.RWMutex
	cfg             *config.Config
	filter          *filter.Engine
	cache           *cache.Cache
	resolver        *upstream.Resolver
	limiter         *security.RateLimiter
	analytics       *analytics.Store
	refreshInFlight sync.Map
	bgWG            sync.WaitGroup
}

func effectiveUpstreams(cfg *config.Config) []string {
	out := append([]string(nil), cfg.Upstreams...)
	if cfg.FallbackEnabled && strings.TrimSpace(cfg.FallbackUpstream) != "" {
		fb := strings.TrimSpace(cfg.FallbackUpstream)
		exists := false
		for _, u := range out {
			if strings.EqualFold(strings.TrimSpace(u), fb) {
				exists = true
				break
			}
		}
		if !exists {
			out = append(out, fb)
		}
	}
	return out
}

// New builds a complete ShieldDNS Engine from cfg.
func New(cfg *config.Config) (*Engine, error) {
	cfgCopy := cfg.Clone()
	flt, err := filter.NewEngine(cfgCopy)
	if err != nil {
		return nil, err
	}
	st := analytics.NewStore(cfgCopy.QueryLogSize)
	st.SetLoggingEnabled(!cfgCopy.DisableQueryLog)
	return &Engine{
		cfg:       cfgCopy,
		filter:    flt,
		cache:     cache.New(cfgCopy.Cache),
		resolver:  upstream.New(effectiveUpstreams(cfgCopy), cfgCopy.UpstreamStrategy, time.Duration(cfgCopy.UpstreamTimeout)*time.Millisecond),
		limiter:   security.NewRateLimiter(cfgCopy.Security.RateLimitQPS),
		analytics: st,
	}, nil
}

// Config returns a deep copy of the active Config.
func (e *Engine) Config() config.Config {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return *e.cfg.Clone()
}

// Filter returns the underlying filter engine.
func (e *Engine) Filter() *filter.Engine { return e.filter }

// Cache returns the underlying DNS cache.
func (e *Engine) Cache() *cache.Cache { return e.cache }

// Resolver returns the active upstream resolver.
func (e *Engine) Resolver() *upstream.Resolver {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.resolver
}

// Analytics returns the analytics store.
func (e *Engine) Analytics() *analytics.Store { return e.analytics }

// MutateConfig safely updates config under lock using copy-on-write rollback semantics,
// reloads filters/upstreams, flushes cache, and optionally persists to disk.
func (e *Engine) MutateConfig(ctx context.Context, fn func(c *config.Config) error, persist bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	next := e.cfg.Clone()
	if err := fn(next); err != nil {
		return err
	}
	if err := next.Validate(); err != nil {
		return err
	}
	// Reload warning (e.g. an unreachable remote list while offline) should not discard valid config mutations.
	_ = e.filter.Reload(ctx, next, false)
	if persist {
		if err := next.Save(); err != nil {
			_ = e.filter.Reload(ctx, e.cfg, false)
			return err
		}
	}
	e.cfg = next
	e.resolver = upstream.New(effectiveUpstreams(next), next.UpstreamStrategy, time.Duration(next.UpstreamTimeout)*time.Millisecond)
	e.limiter = security.NewRateLimiter(next.Security.RateLimitQPS)
	e.cache.UpdateConfig(next.Cache)
	e.cache.Flush()
	e.analytics.SetLoggingEnabled(!next.DisableQueryLog)
	return nil
}

// ReloadBlocklists reloads local and (optionally) remote blocklists live.
func (e *Engine) ReloadBlocklists(ctx context.Context, fetchRemote bool) error {
	e.mu.RLock()
	cfgCopy := e.cfg.Clone()
	e.mu.RUnlock()
	if err := e.filter.Reload(ctx, cfgCopy, fetchRemote); err != nil {
		return err
	}
	e.cache.Flush()
	return nil
}

// TestDomain performs a dry-run policy & threat evaluation for CLI diagnostics and Web UI Rule Tester.
func (e *Engine) TestDomain(domain, qtype, clientIP string) TestTrace {
	dom := dnsmsg.NormalizeDomain(domain)
	if qtype == "" {
		qtype = "A"
	}
	if clientIP == "" {
		clientIP = "127.0.0.1"
	}
	e.mu.RLock()
	secCfg := e.cfg.Security
	e.mu.RUnlock()

	dec := e.filter.Evaluate(dom, clientIP)
	threat := security.AnalyzeDomain(dom, secCfg)

	profileName := ""
	if p := e.filter.MatchClient(clientIP); p != nil {
		profileName = p.Name
	}

	status := analytics.StatusAllowed
	switch dec.Action {
	case filter.ActionRewrite:
		status = analytics.StatusRewritten
	case filter.ActionBlock:
		status = analytics.StatusBlocked
	default:
		if threat.Suspicious {
			if secCfg.ThreatDetector == "block" {
				status = analytics.StatusThreatBlocked
			} else {
				status = analytics.StatusThreatAlert
			}
		}
	}

	return TestTrace{
		Domain:        dom,
		QType:         strings.ToUpper(qtype),
		ClientIP:      clientIP,
		ClientProfile: profileName,
		Decision:      dec,
		Threat:        threat,
		FinalStatus:   status,
	}
}

// HandleDNSWire processes a single raw DNS query packet and returns raw DNS response wire bytes.
func (e *Engine) HandleDNSWire(ctx context.Context, raw []byte, clientIP, protocol string) ([]byte, *analytics.QueryEvent) {
	start := time.Now()
	req, err := dnsmsg.Parse(raw)
	if err != nil || len(req.Questions) == 0 {
		resp := &dnsmsg.Message{
			Header: dnsmsg.Header{
				Flags: dnsmsg.FlagQR | dnsmsg.RCodeFormErr,
			},
		}
		if req != nil {
			resp.Header.ID = req.Header.ID
		} else if len(raw) >= 2 {
			resp.Header.ID = binary.BigEndian.Uint16(raw[0:2])
		}
		wire, _ := resp.Pack()
		ev := &analytics.QueryEvent{
			Timestamp: start,
			ClientIP:  clientIP,
			Protocol:  protocol,
			RCode:     dnsmsg.RCodeName(dnsmsg.RCodeFormErr),
			Status:    analytics.StatusError,
			Reason:    "malformed-dns-packet",
			LatencyMs: msSince(start),
		}
		e.analytics.Record(*ev)
		return wire, ev
	}

	q := req.Questions[0]
	domain := dnsmsg.NormalizeDomain(q.Name)
	qtypeName := dnsmsg.TypeName(q.Type)

	e.mu.RLock()
	secCfg := e.cfg.Security
	blockMode := e.cfg.BlockMode
	disableIPv6 := e.cfg.DisableIPv6
	res := e.resolver
	lim := e.limiter
	e.mu.RUnlock()

	ev := &analytics.QueryEvent{
		Timestamp: start,
		ClientIP:  clientIP,
		Protocol:  protocol,
		Domain:    domain,
		QType:     qtypeName,
	}

	// 1. Per-client token-bucket rate limiter & daily query limit
	clientQPS := 0
	profile := e.filter.MatchClient(clientIP)
	if profile != nil && profile.RateLimitQPS > 0 {
		clientQPS = profile.RateLimitQPS
	}
	if !lim.Allow(clientIP, clientQPS) {
		resp := dnsmsg.NewResponse(req, dnsmsg.RCodeRefused)
		wire, _ := resp.Pack()
		ev.RCode = dnsmsg.RCodeName(dnsmsg.RCodeRefused)
		ev.Status = analytics.StatusRateLimited
		ev.Reason = "rate-limit-exceeded"
		ev.LatencyMs = msSince(start)
		e.analytics.Record(*ev)
		return wire, ev
	}
	if profile != nil && profile.DailyLimit > 0 && !profile.BypassBlocking && !strings.EqualFold(profile.Profile, "Off") && e.filter.PausedUntil().IsZero() {
		qToday, _ := e.analytics.ClientStats(clientIP)
		if int(qToday) >= profile.DailyLimit {
			wire, answers, rcode := buildBlockResponse(req, blockMode)
			ev.RCode = dnsmsg.RCodeName(rcode)
			ev.Status = analytics.StatusBlocked
			ev.Reason = "device-daily-limit"
			ev.Rule = fmt.Sprintf("limit:%d", profile.DailyLimit)
			ev.Answers = answers
			ev.LatencyMs = msSince(start)
			e.analytics.Record(*ev)
			return wire, ev
		}
	}

	// 1b. IPv6 (AAAA) disable option — returns RFC 4074 empty NOERROR (NODATA)
	if disableIPv6 && q.Type == dnsmsg.TypeAAAA {
		resp := dnsmsg.NewResponse(req, dnsmsg.RCodeNoError)
		wire, _ := resp.Pack()
		ev.RCode = dnsmsg.RCodeName(dnsmsg.RCodeNoError)
		ev.Status = analytics.StatusAllowed
		ev.Reason = "ipv6-disabled"
		ev.LatencyMs = msSince(start)
		e.analytics.Record(*ev)
		return wire, ev
	}

	// 2. Filter & Rewrite evaluation (rewrites, SafeSearch, allowlist, services, schedules, blocklists)
	dec := e.filter.Evaluate(domain, clientIP)
	switch dec.Action {
	case filter.ActionRewrite:
		wire, answers, rcode := e.resolveRewriteResponse(ctx, req, dec.Rewrite, clientIP, res)
		ev.RCode = dnsmsg.RCodeName(rcode)
		ev.Status = analytics.StatusRewritten
		ev.Reason = dec.Reason
		ev.Rule = dec.Rule
		ev.Answers = answers
		ev.LatencyMs = msSince(start)
		e.analytics.Record(*ev)
		return wire, ev

	case filter.ActionBlock:
		// The DoH canary must be NXDOMAIN (not 0.0.0.0) or browsers will
		// not recognise it and will keep using DNS-over-HTTPS.
		effectiveMode := blockMode
		if dec.Reason == "doh-canary" {
			effectiveMode = "nxdomain"
		}
		wire, answers, rcode := buildBlockResponse(req, effectiveMode)
		ev.RCode = dnsmsg.RCodeName(rcode)
		ev.Status = analytics.StatusBlocked
		ev.Reason = dec.Reason
		ev.Rule = dec.Rule
		ev.Answers = answers
		ev.LatencyMs = msSince(start)
		e.analytics.Record(*ev)
		return wire, ev
	}

	// 3. Heuristic Threat Analyzer (DNS Tunneling & DGA)
	threat := security.AnalyzeDomain(domain, secCfg)
	if threat.Suspicious {
		ev.ThreatInfo = fmt.Sprintf("[%s score=%d] %s", threat.Category, threat.Score, threat.Reason)
		if secCfg.ThreatDetector == "block" {
			wire, answers, rcode := buildBlockResponse(req, blockMode)
			ev.RCode = dnsmsg.RCodeName(rcode)
			ev.Status = analytics.StatusThreatBlocked
			ev.Reason = threat.Category
			ev.Rule = threat.Reason
			ev.Answers = answers
			ev.LatencyMs = msSince(start)
			e.analytics.Record(*ev)
			e.dispatchWebhook(secCfg.WebhookURL, *ev)
			return wire, ev
		}
	}

	// 4. Smart DNS Cache (only used for standard allowed queries)
	if cachedWire, rcode, hitStatus := e.cache.Get(domain, q.Type, req.Header.ID); hitStatus != cache.Miss {
		if parsed, perr := dnsmsg.Parse(cachedWire); perr == nil {
			ev.Answers = parsed.AnswerSummary()
		}
		ev.RCode = dnsmsg.RCodeName(rcode)
		if hitStatus == cache.Stale {
			ev.Status = analytics.StatusStaleCached
			ev.Reason = "serve-stale"
			e.refreshStaleAsync(domain, q.Type, clientIP, raw, res, secCfg)
		} else {
			ev.Status = analytics.StatusCached
			ev.Reason = "cache-hit"
		}
		if threat.Suspicious {
			ev.Status = analytics.StatusThreatAlert
		}
		ev.LatencyMs = msSince(start)
		e.analytics.Record(*ev)
		return cachedWire, ev
	}

	// 5. Upstream resolution
	upWire, upAddr, upErr := res.Exchange(ctx, raw)
	if upErr != nil {
		resp := dnsmsg.NewResponse(req, dnsmsg.RCodeServFail)
		wire, _ := resp.Pack()
		ev.RCode = dnsmsg.RCodeName(dnsmsg.RCodeServFail)
		ev.Status = analytics.StatusError
		ev.Reason = upErr.Error()
		ev.LatencyMs = msSince(start)
		e.analytics.Record(*ev)
		return wire, ev
	}

	upWire = dnsmsg.RewriteID(upWire, req.Header.ID)
	parsedUp, parseErr := dnsmsg.Parse(upWire)
	ev.Upstream = upAddr

	if parseErr == nil {
		// 6. CNAME Cloaking Uncloaker
		if secCfg.CNAMEUncloaking {
			for _, cname := range parsedUp.ExtractCNAMEs() {
				if blocked, cdec := e.filter.IsDomainBlocked(cname, clientIP); blocked {
					wire, answers, rcode := buildBlockResponse(req, blockMode)
					ev.RCode = dnsmsg.RCodeName(rcode)
					ev.Status = analytics.StatusCNAMECloaked
					ev.Reason = "cname-cloaking"
					ev.Rule = fmt.Sprintf("%s -> %s (%s)", domain, cname, cdec.Rule)
					ev.ThreatInfo = fmt.Sprintf("CNAME cloaked tracker: %s", cname)
					ev.Answers = answers
					ev.LatencyMs = msSince(start)
					e.analytics.Record(*ev)
					e.dispatchWebhook(secCfg.WebhookURL, *ev)
					return wire, ev
				}
			}
		}

		// 7. DNS Rebinding Guard
		if secCfg.RebindingGuard {
			if badIP, isRebind := security.CheckRebinding(domain, parsedUp.ExtractIPs(), secCfg.RebindingExempt); isRebind {
				resp := dnsmsg.NewResponse(req, dnsmsg.RCodeRefused)
				wire, _ := resp.Pack()
				ev.RCode = dnsmsg.RCodeName(dnsmsg.RCodeRefused)
				ev.Status = analytics.StatusRebindBlocked
				ev.Reason = "dns-rebinding"
				ev.ThreatInfo = fmt.Sprintf("blocked private IP %s for public domain %s", badIP.String(), domain)
				ev.LatencyMs = msSince(start)
				e.analytics.Record(*ev)
				e.dispatchWebhook(secCfg.WebhookURL, *ev)
				return wire, ev
			}
		}

		ev.RCode = dnsmsg.RCodeName(parsedUp.Header.RCode())
		ev.Answers = parsedUp.AnswerSummary()

		// Cache successful or NXDOMAIN answers
		rc := parsedUp.Header.RCode()
		if rc == dnsmsg.RCodeNoError || rc == dnsmsg.RCodeNXDomain {
			ttl := parsedUp.MinTTL(60)
			e.cache.Put(domain, q.Type, rc, ttl, upWire)
		}
	}

	if threat.Suspicious {
		ev.Status = analytics.StatusThreatAlert
		ev.Reason = threat.Category
		e.dispatchWebhook(secCfg.WebhookURL, *ev)
	} else {
		ev.Status = analytics.StatusAllowed
	}
	ev.LatencyMs = msSince(start)
	e.analytics.Record(*ev)
	return upWire, ev
}

func (e *Engine) refreshStaleAsync(domain string, qtype uint16, clientIP string, rawQuery []byte, res *upstream.Resolver, secCfg config.SecurityConfig) {
	key := fmt.Sprintf("%s:%d", domain, qtype)
	if _, loaded := e.refreshInFlight.LoadOrStore(key, struct{}{}); loaded {
		return
	}
	queryCopy := append([]byte(nil), rawQuery...)
	exemptCopy := append([]string(nil), secCfg.RebindingExempt...)
	e.bgWG.Add(1)
	go func() {
		defer e.bgWG.Done()
		defer e.refreshInFlight.Delete(key)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		upWire, _, err := res.Exchange(ctx, queryCopy)
		if err != nil {
			return
		}
		parsed, perr := dnsmsg.Parse(upWire)
		if perr != nil {
			return
		}
		// Enforce security shields before updating the cache.
		if secCfg.CNAMEUncloaking {
			for _, cname := range parsed.ExtractCNAMEs() {
				if blocked, _ := e.filter.IsDomainBlocked(cname, clientIP); blocked {
					return
				}
			}
		}
		if secCfg.RebindingGuard {
			if _, isRebind := security.CheckRebinding(domain, parsed.ExtractIPs(), exemptCopy); isRebind {
				return
			}
		}
		rc := parsed.Header.RCode()
		if rc == dnsmsg.RCodeNoError || rc == dnsmsg.RCodeNXDomain {
			e.cache.Put(domain, qtype, rc, parsed.MinTTL(60), upWire)
		}
	}()
}

func (e *Engine) dispatchWebhook(webhookURL string, ev analytics.QueryEvent) {
	if strings.TrimSpace(webhookURL) == "" {
		return
	}
	e.bgWG.Add(1)
	go func() {
		defer e.bgWG.Done()
		body, err := json.Marshal(ev)
		if err != nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhookURL, bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	}()
}

// ServeDNS runs the UDP (and optionally TCP) DNS server on addr until ctx is cancelled.
// It returns the bound address via readyCh (optional) once sockets are listening.
func (e *Engine) ServeDNS(ctx context.Context, addr string, enableTCP bool, readyCh chan<- string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return fmt.Errorf("listen UDP %s: %w", addr, err)
	}
	boundAddr := pc.LocalAddr().String()

	var tcpLn net.Listener
	if enableTCP {
		tcpLn, err = net.Listen("tcp", boundAddr)
		if err != nil {
			_ = pc.Close()
			return fmt.Errorf("listen TCP %s: %w", boundAddr, err)
		}
	}

	if readyCh != nil {
		readyCh <- boundAddr
	}

	var wg sync.WaitGroup

	// Close listeners when ctx cancels.
	go func() {
		<-ctx.Done()
		_ = pc.Close()
		if tcpLn != nil {
			_ = tcpLn.Close()
		}
	}()

	// UDP loop
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 4096)
		for {
			n, remote, readErr := pc.ReadFrom(buf)
			if readErr != nil {
				if ctx.Err() != nil {
					return
				}
				continue
			}
			pkt := append([]byte(nil), buf[:n]...)
			clientIP := extractHostIP(remote.String())
			wg.Add(1)
			go func() {
				defer wg.Done()
				resp, _ := e.HandleDNSWire(ctx, pkt, clientIP, "udp")
				if len(resp) > 0 {
					_, _ = pc.WriteTo(resp, remote)
				}
			}()
		}
	}()

	// TCP loop
	if tcpLn != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				conn, accErr := tcpLn.Accept()
				if accErr != nil {
					if ctx.Err() != nil {
						return
					}
					continue
				}
				wg.Add(1)
				go func(c net.Conn) {
					defer wg.Done()
					defer c.Close()
					e.handleTCPConn(ctx, c)
				}(conn)
			}
		}()
	}

	wg.Wait()
	e.bgWG.Wait()
	return nil
}

func (e *Engine) handleTCPConn(ctx context.Context, conn net.Conn) {
	const maxQueriesPerConn = 64
	clientIP := extractHostIP(conn.RemoteAddr().String())
	var lenBuf [2]byte

	for i := 0; i < maxQueriesPerConn; i++ {
		if ctx.Err() != nil {
			return
		}
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if msgLen < 12 || msgLen > 65535 {
			return
		}
		pkt := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, pkt); err != nil {
			return
		}
		resp, _ := e.HandleDNSWire(ctx, pkt, clientIP, "tcp")
		if len(resp) == 0 || len(resp) > 65535 {
			return
		}
		frame := make([]byte, 2+len(resp))
		binary.BigEndian.PutUint16(frame[0:2], uint16(len(resp)))
		copy(frame[2:], resp)
		if _, err := conn.Write(frame); err != nil {
			return
		}
	}
}

func buildBlockResponse(req *dnsmsg.Message, mode string) ([]byte, []string, uint16) {
	q := req.Questions[0]
	switch mode {
	case "nxdomain":
		resp := dnsmsg.NewResponse(req, dnsmsg.RCodeNXDomain)
		wire, _ := resp.Pack()
		return wire, nil, dnsmsg.RCodeNXDomain
	case "refused":
		resp := dnsmsg.NewResponse(req, dnsmsg.RCodeRefused)
		wire, _ := resp.Pack()
		return wire, nil, dnsmsg.RCodeRefused
	case "block-page":
		resp := dnsmsg.NewResponse(req, dnsmsg.RCodeNoError)
		var answers []string
		switch q.Type {
		case dnsmsg.TypeA:
			resp.AddA(q.Name, 30, net.IPv4(127, 0, 0, 1))
			answers = []string{"127.0.0.1"}
		case dnsmsg.TypeAAAA:
			resp.AddAAAA(q.Name, 30, net.IPv6loopback)
			answers = []string{"::1"}
		}
		wire, _ := resp.Pack()
		return wire, answers, dnsmsg.RCodeNoError
	default: // null-ip (0.0.0.0 / ::)
		resp := dnsmsg.NewResponse(req, dnsmsg.RCodeNoError)
		var answers []string
		switch q.Type {
		case dnsmsg.TypeA:
			resp.AddA(q.Name, 30, net.IPv4zero)
			answers = []string{"0.0.0.0"}
		case dnsmsg.TypeAAAA:
			resp.AddAAAA(q.Name, 30, net.IPv6zero)
			answers = []string{"::"}
		}
		wire, _ := resp.Pack()
		return wire, answers, dnsmsg.RCodeNoError
	}
}

func (e *Engine) resolveRewriteResponse(ctx context.Context, req *dnsmsg.Message, rw *config.RewriteRule, clientIP string, res *upstream.Resolver) ([]byte, []string, uint16) {
	q := req.Questions[0]
	resp := dnsmsg.NewResponse(req, dnsmsg.RCodeNoError)
	ttl := rw.TTL
	if ttl == 0 {
		ttl = 300
	}

	switch strings.ToUpper(rw.Type) {
	case "A":
		if q.Type == dnsmsg.TypeA || q.Type == dnsmsg.TypeANY {
			if ip := net.ParseIP(rw.Answer); ip != nil && ip.To4() != nil {
				resp.AddA(q.Name, ttl, ip)
			}
		}
	case "AAAA":
		if q.Type == dnsmsg.TypeAAAA || q.Type == dnsmsg.TypeANY {
			if ip := net.ParseIP(rw.Answer); ip != nil && ip.To4() == nil {
				resp.AddAAAA(q.Name, ttl, ip)
			}
		}
	case "CNAME":
		resp.AddCNAME(q.Name, ttl, rw.Answer)
		if q.Type != dnsmsg.TypeCNAME {
			e.chaseCNAME(ctx, resp, rw.Answer, q.Type, clientIP, res)
		}
	case "TXT":
		if q.Type == dnsmsg.TypeTXT || q.Type == dnsmsg.TypeANY {
			resp.AddTXT(q.Name, ttl, rw.Answer)
		}
	}

	wire, _ := resp.Pack()
	return wire, resp.AnswerSummary(), dnsmsg.RCodeNoError
}

// chaseCNAME resolves a rewritten CNAME target (such as SafeSearch targets or split-horizon aliases)
// so stub resolvers receive both the CNAME and the terminal A/AAAA/TXT answer records.
func (e *Engine) chaseCNAME(ctx context.Context, resp *dnsmsg.Message, target string, qtype uint16, clientIP string, res *upstream.Resolver) {
	visited := map[string]bool{}
	if len(resp.Questions) > 0 {
		visited[dnsmsg.NormalizeDomain(resp.Questions[0].Name)] = true
	}
	cur := dnsmsg.NormalizeDomain(target)

	for hop := 0; hop < 4 && cur != "" && !visited[cur]; hop++ {
		visited[cur] = true

		// 1. Check local rewrites first for zero-latency split-horizon CNAME chains.
		dec := e.filter.Evaluate(cur, clientIP)
		if dec.Action == filter.ActionRewrite && dec.Rewrite != nil {
			nextRW := dec.Rewrite
			nextTTL := nextRW.TTL
			if nextTTL == 0 {
				nextTTL = 300
			}
			switch strings.ToUpper(nextRW.Type) {
			case "A":
				if qtype == dnsmsg.TypeA || qtype == dnsmsg.TypeANY {
					if ip := net.ParseIP(nextRW.Answer); ip != nil && ip.To4() != nil {
						resp.AddA(cur, nextTTL, ip)
					}
				}
				return
			case "AAAA":
				if qtype == dnsmsg.TypeAAAA || qtype == dnsmsg.TypeANY {
					if ip := net.ParseIP(nextRW.Answer); ip != nil && ip.To4() == nil {
						resp.AddAAAA(cur, nextTTL, ip)
					}
				}
				return
			case "TXT":
				if qtype == dnsmsg.TypeTXT || qtype == dnsmsg.TypeANY {
					resp.AddTXT(cur, nextTTL, nextRW.Answer)
				}
				return
			case "CNAME":
				nextTarget := dnsmsg.NormalizeDomain(nextRW.Answer)
				if nextTarget != "" && !visited[nextTarget] {
					resp.AddCNAME(cur, nextTTL, nextTarget)
					cur = nextTarget
					continue
				}
				return
			}
		}

		// 2. Check cache or upstream resolver for external CNAME targets (e.g. SafeSearch).
		if cachedWire, _, hit := e.cache.Get(cur, qtype, 1); hit != cache.Miss {
			if parsed, err := dnsmsg.Parse(cachedWire); err == nil {
				resp.Answers = append(resp.Answers, parsed.Answers...)
			}
			return
		}
		if res == nil {
			return
		}
		subQ := dnsmsg.NewQuery(1, cur, qtype)
		subWire, err := subQ.Pack()
		if err != nil {
			return
		}
		upWire, _, err := res.Exchange(ctx, subWire)
		if err != nil {
			return
		}
		parsed, err := dnsmsg.Parse(upWire)
		if err != nil {
			return
		}
		rc := parsed.Header.RCode()
		if rc == dnsmsg.RCodeNoError || rc == dnsmsg.RCodeNXDomain {
			e.cache.Put(cur, qtype, rc, parsed.MinTTL(60), upWire)
		}
		resp.Answers = append(resp.Answers, parsed.Answers...)
		return
	}
}

func extractHostIP(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

func msSince(t time.Time) float64 {
	return float64(time.Since(t).Microseconds()) / 1000.0
}
