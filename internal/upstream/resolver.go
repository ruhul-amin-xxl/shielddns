package upstream

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Stats reports health and latency metrics for a single upstream endpoint.
type Stats struct {
	Address      string  `json:"address"`
	Protocol     string  `json:"protocol"`
	Requests     uint64  `json:"requests"`
	Failures     uint64  `json:"failures"`
	AvgLatencyMs float64 `json:"avgLatencyMs"`
	Healthy      bool    `json:"healthy"`
	LastError    string  `json:"lastError,omitempty"`
}

type endpoint struct {
	raw      string
	proto    string // "doh", "dot", "tcp", "udp"
	addr     string
	sni      string
	mu       sync.Mutex
	requests uint64
	failures uint64
	emaMs    float64
	lastErr  string
	healthy  bool
}

// Resolver forwards DNS wire queries to configured DoH, DoT, TCP, and UDP upstreams.
type Resolver struct {
	strategy   string
	timeout    time.Duration
	endpoints  []*endpoint
	httpClient *http.Client
	rrCounter  atomic.Uint64
}

// New creates a multi-protocol upstream Resolver.
func New(addrs []string, strategy string, timeout time.Duration) *Resolver {
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	if strategy == "" {
		strategy = "fastest"
	}
	eps := make([]*endpoint, 0, len(addrs))
	for _, raw := range addrs {
		if ep := parseEndpoint(raw); ep != nil {
			eps = append(eps, ep)
		}
	}
	return &Resolver{
		strategy:  strategy,
		timeout:   timeout,
		endpoints: eps,
		httpClient: &http.Client{
			Timeout: timeout,
		},
	}
}

func parseEndpoint(raw string) *endpoint {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	ep := &endpoint{raw: s, healthy: true}
	switch {
	case strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://"):
		ep.proto = "doh"
		ep.addr = s
	case strings.HasPrefix(s, "tls://"):
		ep.proto = "dot"
		rest := strings.TrimPrefix(s, "tls://")
		if _, _, err := net.SplitHostPort(rest); err != nil {
			rest = net.JoinHostPort(rest, "853")
		}
		ep.addr = rest
		host, _, _ := net.SplitHostPort(rest)
		ep.sni = host
	case strings.HasPrefix(s, "tcp://"):
		ep.proto = "tcp"
		rest := strings.TrimPrefix(s, "tcp://")
		if _, _, err := net.SplitHostPort(rest); err != nil {
			rest = net.JoinHostPort(rest, "53")
		}
		ep.addr = rest
	default:
		ep.proto = "udp"
		rest := strings.TrimPrefix(s, "udp://")
		if _, _, err := net.SplitHostPort(rest); err != nil {
			rest = net.JoinHostPort(rest, "53")
		}
		ep.addr = rest
	}
	return ep
}

// Exchange sends a raw DNS wire query using the configured strategy and returns the raw wire response
// and the upstream address that answered it.
func (r *Resolver) Exchange(ctx context.Context, query []byte) ([]byte, string, error) {
	if len(r.endpoints) == 0 {
		return nil, "", errors.New("no upstream DNS servers configured")
	}

	switch r.strategy {
	case "fastest":
		return r.exchangeFastest(ctx, query)
	case "round-robin":
		return r.exchangeRoundRobin(ctx, query)
	default:
		return r.exchangeFailover(ctx, query, 0)
	}
}

func (r *Resolver) exchangeFastest(ctx context.Context, query []byte) ([]byte, string, error) {
	if len(r.endpoints) == 1 {
		resp, err := r.queryEndpoint(ctx, r.endpoints[0], query, nil)
		return resp, r.endpoints[0].raw, err
	}

	raceCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	var won atomic.Bool
	type result struct {
		resp []byte
		addr string
		err  error
	}
	ch := make(chan result, len(r.endpoints))
	for _, ep := range r.endpoints {
		ep := ep
		go func() {
			resp, err := r.queryEndpoint(raceCtx, ep, query, &won)
			ch <- result{resp: resp, addr: ep.raw, err: err}
		}()
	}

	var lastErr error
	var fallback []byte
	var fallbackAddr string
	for i := 0; i < len(r.endpoints); i++ {
		res := <-ch
		if res.err == nil && len(res.resp) >= 12 {
			// A fast SERVFAIL/REFUSED (e.g. an ISP or firewall instantly
			// refusing UDP/53) must not beat a slower upstream that would
			// actually answer. Keep it only as a last-resort fallback.
			if isErrorRCode(res.resp) {
				fallback, fallbackAddr = res.resp, res.addr
				continue
			}
			won.Store(true)
			cancel()
			return res.resp, res.addr, nil
		}
		if res.err != nil {
			lastErr = res.err
		}
	}
	if fallback != nil {
		return fallback, fallbackAddr, nil
	}
	if lastErr == nil {
		lastErr = errors.New("all upstreams failed")
	}
	return nil, "", lastErr
}

// isErrorRCode reports whether a DNS wire response carries SERVFAIL or
// REFUSED, which mean "this upstream could not answer" rather than a real
// answer (NXDOMAIN is a real answer and is not treated as an error).
func isErrorRCode(resp []byte) bool {
	if len(resp) < 4 {
		return false
	}
	rcode := binary.BigEndian.Uint16(resp[2:4]) & 0x000F
	return rcode == 2 || rcode == 5 // SERVFAIL, REFUSED
}

func (r *Resolver) exchangeRoundRobin(ctx context.Context, query []byte) ([]byte, string, error) {
	start := int(r.rrCounter.Add(1)-1) % len(r.endpoints)
	return r.exchangeFailover(ctx, query, start)
}

func (r *Resolver) exchangeFailover(ctx context.Context, query []byte, startIdx int) ([]byte, string, error) {
	var lastErr error
	var fallback []byte
	var fallbackAddr string
	n := len(r.endpoints)
	for i := 0; i < n; i++ {
		ep := r.endpoints[(startIdx+i)%n]
		resp, err := r.queryEndpoint(ctx, ep, query, nil)
		if err == nil && len(resp) >= 12 {
			if isErrorRCode(resp) {
				fallback, fallbackAddr = resp, ep.raw
				continue
			}
			return resp, ep.raw, nil
		}
		lastErr = err
	}
	if fallback != nil {
		return fallback, fallbackAddr, nil
	}
	if lastErr == nil {
		lastErr = errors.New("all upstreams failed")
	}
	return nil, "", lastErr
}

func (r *Resolver) queryEndpoint(ctx context.Context, ep *endpoint, query []byte, racedWon *atomic.Bool) ([]byte, error) {
	qCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	start := time.Now()
	var resp []byte
	var err error

	switch ep.proto {
	case "doh":
		resp, err = r.exchangeDoH(qCtx, ep.addr, query)
	case "dot":
		resp, err = r.exchangeDoT(qCtx, ep.addr, ep.sni, query)
	case "tcp":
		resp, err = r.exchangeTCP(qCtx, ep.addr, query)
	default:
		resp, err = r.exchangeUDP(qCtx, ep.addr, query)
		// Fallback to TCP if TC (truncated) bit is set
		if err == nil && len(resp) >= 4 && binary.BigEndian.Uint16(resp[2:4])&(1<<9) != 0 {
			if tcpResp, tcpErr := r.exchangeTCP(qCtx, ep.addr, query); tcpErr == nil {
				resp = tcpResp
			}
		}
	}

	// Do not penalize slower healthy upstreams canceled after a faster sibling already won.
	if err != nil && racedWon != nil && racedWon.Load() && (errors.Is(err, context.Canceled) || ctx.Err() == context.Canceled) {
		return nil, err
	}

	elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0
	ep.record(elapsedMs, err)
	return resp, err
}

func (ep *endpoint) record(elapsedMs float64, err error) {
	ep.mu.Lock()
	defer ep.mu.Unlock()
	ep.requests++
	if err != nil {
		ep.failures++
		ep.lastErr = err.Error()
		ep.healthy = false
		return
	}
	ep.healthy = true
	ep.lastErr = ""
	if ep.emaMs == 0 {
		ep.emaMs = elapsedMs
	} else {
		ep.emaMs = ep.emaMs*0.8 + elapsedMs*0.2
	}
}

func (r *Resolver) exchangeDoH(ctx context.Context, endpointURL string, query []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("User-Agent", "ShieldDNS/0.1")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
	if err != nil {
		return nil, err
	}
	if len(body) < 12 {
		return nil, errors.New("short DoH response")
	}
	return body, nil
}

func (r *Resolver) exchangeDoT(ctx context.Context, addr, sni string, query []byte) ([]byte, error) {
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: r.timeout},
		Config: &tls.Config{
			ServerName: sni,
			MinVersion: tls.VersionTLS12,
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return exchangeFramedStream(ctx, conn, query, r.timeout)
}

func (r *Resolver) exchangeTCP(ctx context.Context, addr string, query []byte) ([]byte, error) {
	dialer := &net.Dialer{Timeout: r.timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return exchangeFramedStream(ctx, conn, query, r.timeout)
}

func exchangeFramedStream(ctx context.Context, conn net.Conn, query []byte, timeout time.Duration) ([]byte, error) {
	if len(query) > 65535 {
		return nil, errors.New("DNS query exceeds 65535-byte TCP limit")
	}
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 {
		return nil, errors.New("short TCP/DoT DNS response")
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func (r *Resolver) exchangeUDP(ctx context.Context, addr string, query []byte) ([]byte, error) {
	if len(query) < 2 {
		return nil, errors.New("short UDP DNS query")
	}
	dialer := &net.Dialer{Timeout: r.timeout}
	conn, err := dialer.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	deadline := time.Now().Add(r.timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	if n < 12 {
		return nil, errors.New("short UDP DNS response")
	}
	if buf[0] != query[0] || buf[1] != query[1] {
		return nil, errors.New("mismatched UDP DNS transaction ID")
	}
	return append([]byte(nil), buf[:n]...), nil
}

// Stats returns a snapshot of all upstream endpoints' health and latency.
func (r *Resolver) Stats() []Stats {
	out := make([]Stats, 0, len(r.endpoints))
	for _, ep := range r.endpoints {
		ep.mu.Lock()
		out = append(out, Stats{
			Address:      ep.raw,
			Protocol:     ep.proto,
			Requests:     ep.requests,
			Failures:     ep.failures,
			AvgLatencyMs: math.Round(ep.emaMs*100) / 100,
			Healthy:      ep.healthy,
			LastError:    ep.lastErr,
		})
		ep.mu.Unlock()
	}
	return out
}

// ProbeEndpoint sends a single DNS wire probe to rawAddr and returns its round-trip latency in ms.
func ProbeEndpoint(ctx context.Context, rawAddr string, query []byte, timeout time.Duration) (float64, error) {
	if timeout <= 0 {
		timeout = 2500 * time.Millisecond
	}
	r := New([]string{rawAddr}, "failover", timeout)
	if len(r.endpoints) == 0 {
		return 0, errors.New("invalid upstream endpoint")
	}
	start := time.Now()
	_, _, err := r.Exchange(ctx, query)
	elapsed := math.Round(float64(time.Since(start).Microseconds())/10.0) / 100.0
	if err != nil {
		return elapsed, err
	}
	return elapsed, nil
}
