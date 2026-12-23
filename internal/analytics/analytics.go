package analytics

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"
)

// QueryStatus classifies how a DNS query was handled.
type QueryStatus string

const (
	StatusAllowed       QueryStatus = "allowed"
	StatusCached        QueryStatus = "cached"
	StatusStaleCached   QueryStatus = "stale_cached"
	StatusBlocked       QueryStatus = "blocked"
	StatusRewritten     QueryStatus = "rewritten"
	StatusCNAMECloaked  QueryStatus = "cname_cloaked"
	StatusRebindBlocked QueryStatus = "rebind_blocked"
	StatusThreatBlocked QueryStatus = "threat_blocked"
	StatusThreatAlert   QueryStatus = "threat_alert"
	StatusRateLimited   QueryStatus = "rate_limited"
	StatusError         QueryStatus = "error"
)

// QueryEvent represents a single DNS request recorded in the query log.
type QueryEvent struct {
	ID         uint64      `json:"id"`
	Timestamp  time.Time   `json:"timestamp"`
	ClientIP   string      `json:"clientIp"`
	Protocol   string      `json:"protocol"` // udp, tcp, doh
	Domain     string      `json:"domain"`
	QType      string      `json:"qtype"`
	RCode      string      `json:"rcode"`
	Status     QueryStatus `json:"status"`
	Reason     string      `json:"reason,omitempty"`
	Rule       string      `json:"rule,omitempty"`
	Upstream   string      `json:"upstream,omitempty"`
	Answers    []string    `json:"answers,omitempty"`
	LatencyMs  float64     `json:"latencyMs"`
	ThreatInfo string      `json:"threatInfo,omitempty"`
}

// TopItem represents an aggregated top-N metric entry.
type TopItem struct {
	Name  string `json:"name"`
	Count uint64 `json:"count"`
}

// TimeBucket stores per-minute traffic counters for the dashboard chart.
type TimeBucket struct {
	Minute  string `json:"minute"`
	Total   uint64 `json:"total"`
	Blocked uint64 `json:"blocked"`
}

// Summary contains high-level dashboard metrics.
type Summary struct {
	UptimeSeconds   int64        `json:"uptimeSeconds"`
	TotalQueries    uint64       `json:"totalQueries"`
	AllowedQueries  uint64       `json:"allowedQueries"`
	BlockedQueries  uint64       `json:"blockedQueries"`
	CachedQueries   uint64       `json:"cachedQueries"`
	Rewritten       uint64       `json:"rewrittenQueries"`
	ThreatsDetected uint64       `json:"threatsDetected"`
	CNAMEUncloaked  uint64       `json:"cnameUncloaked"`
	RebindsBlocked  uint64       `json:"rebindsBlocked"`
	RateLimited     uint64       `json:"rateLimited"`
	BlockPercent    float64      `json:"blockPercent"`
	CachePercent    float64      `json:"cachePercent"`
	AvgLatencyMs    float64      `json:"avgLatencyMs"`
	TopBlocked      []TopItem    `json:"topBlocked"`
	TopDomains      []TopItem    `json:"topDomains"`
	TopClients      []TopItem    `json:"topClients"`
	Timeline        []TimeBucket `json:"timeline"`
}

// Store maintains thread-safe analytics counters, ring-buffer query logs, and security events.
type Store struct {
	mu              sync.RWMutex
	startedAt       time.Time
	capacity        int
	loggingDisabled bool
	events          []QueryEvent
	threats         []QueryEvent
	nextID          uint64
	total           uint64
	blocked         uint64
	cached          uint64
	rewritten       uint64
	threatCount     uint64
	cnameBlocked    uint64
	rebindCount     uint64
	rateLimited     uint64
	totalLatMs      float64
	domainCounts    map[string]uint64
	blockCounts     map[string]uint64
	clientCounts    map[string]uint64
	clientBlocked   map[string]uint64
	buckets         map[int64]*TimeBucket
}

// NewStore creates a new analytics store with a ring buffer of capacity entries.
func NewStore(capacity int) *Store {
	if capacity <= 0 {
		capacity = 5000
	}
	return &Store{
		startedAt:     time.Now(),
		capacity:      capacity,
		events:        make([]QueryEvent, 0, min(capacity, 512)),
		threats:       make([]QueryEvent, 0, 128),
		domainCounts:  make(map[string]uint64),
		blockCounts:   make(map[string]uint64),
		clientCounts:  make(map[string]uint64),
		clientBlocked: make(map[string]uint64),
		buckets:       make(map[int64]*TimeBucket),
	}
}

// SetLoggingEnabled toggles whether individual query events are stored in the ring buffer.
func (s *Store) SetLoggingEnabled(enabled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loggingDisabled = !enabled
}

// LoggingEnabled reports whether query event logging is active.
func (s *Store) LoggingEnabled() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return !s.loggingDisabled
}

// ClearEvents clears the stored query log ring buffer without resetting aggregate stats.
func (s *Store) ClearEvents() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = s.events[:0]
}

// ClientStats returns total and blocked query counts recorded for clientIP.
func (s *Store) ClientStats(clientIP string) (uint64, uint64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.clientCounts[clientIP], s.clientBlocked[clientIP]
}

// AllClientStats returns a snapshot map of clientIP -> [totalQueries, blockedQueries].
func (s *Store) AllClientStats() map[string][2]uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string][2]uint64, len(s.clientCounts))
	for ip, tot := range s.clientCounts {
		out[ip] = [2]uint64{tot, s.clientBlocked[ip]}
	}
	return out
}

// Record ingests a QueryEvent and updates all aggregates.
func (s *Store) Record(ev QueryEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.nextID++
	ev.ID = s.nextID
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now()
	}
	ev.LatencyMs = math.Round(ev.LatencyMs*100) / 100

	s.total++
	s.totalLatMs += ev.LatencyMs

	isBlocked := false
	switch ev.Status {
	case StatusBlocked:
		s.blocked++
		isBlocked = true
	case StatusCNAMECloaked:
		s.blocked++
		s.cnameBlocked++
		s.threatCount++
		isBlocked = true
	case StatusRebindBlocked:
		s.blocked++
		s.rebindCount++
		s.threatCount++
		isBlocked = true
	case StatusThreatBlocked:
		s.blocked++
		s.threatCount++
		isBlocked = true
	case StatusThreatAlert:
		s.threatCount++
	case StatusRateLimited:
		s.rateLimited++
		isBlocked = true
	case StatusCached, StatusStaleCached:
		s.cached++
	case StatusRewritten:
		s.rewritten++
	}

	if ev.Domain != "" {
		incrementBoundedCounter(s.domainCounts, ev.Domain)
		if isBlocked {
			incrementBoundedCounter(s.blockCounts, ev.Domain)
		}
	}
	if ev.ClientIP != "" {
		incrementBoundedCounter(s.clientCounts, ev.ClientIP)
		if isBlocked {
			incrementBoundedCounter(s.clientBlocked, ev.ClientIP)
		}
	}

	if !s.loggingDisabled {
		if len(s.events) < s.capacity {
			s.events = append(s.events, ev)
		} else {
			copy(s.events, s.events[1:])
			s.events[len(s.events)-1] = ev
		}
	}

	if ev.Status == StatusCNAMECloaked || ev.Status == StatusRebindBlocked ||
		ev.Status == StatusThreatBlocked || ev.Status == StatusThreatAlert || ev.Status == StatusRateLimited {
		if len(s.threats) < 500 {
			s.threats = append(s.threats, ev)
		} else {
			copy(s.threats, s.threats[1:])
			s.threats[len(s.threats)-1] = ev
		}
	}

	minKey := ev.Timestamp.Unix() / 60
	b, ok := s.buckets[minKey]
	if !ok {
		b = &TimeBucket{Minute: ev.Timestamp.Format("15:04")}
		s.buckets[minKey] = b
		if len(s.buckets) > 65 {
			cutoff := minKey - 60
			for k := range s.buckets {
				if k < cutoff {
					delete(s.buckets, k)
				}
			}
		}
	}
	b.Total++
	if isBlocked {
		b.Blocked++
	}
}

// QueryLog returns newest-first filtered query events up to limit.
func (s *Store) QueryLog(search, statusFilter string, limit int) []QueryEvent {
	return s.QueryLogFiltered(search, statusFilter, "", limit)
}

// QueryLogFiltered returns newest-first query events filtered by search, status, and DNS record type.
func (s *Store) QueryLogFiltered(search, statusFilter, qtypeFilter string, limit int) []QueryEvent {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	search = strings.ToLower(strings.TrimSpace(search))
	statusFilter = strings.ToLower(strings.TrimSpace(statusFilter))
	qtypeFilter = strings.ToUpper(strings.TrimSpace(qtypeFilter))

	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]QueryEvent, 0, min(limit, len(s.events)))
	for i := len(s.events) - 1; i >= 0 && len(out) < limit; i-- {
		ev := s.events[i]
		if qtypeFilter != "" && qtypeFilter != "ALL" && strings.ToUpper(ev.QType) != qtypeFilter {
			continue
		}
		if statusFilter != "" && statusFilter != "all" {
			switch statusFilter {
			case "blocked_any", "blocked":
				if ev.Status != StatusBlocked && ev.Status != StatusCNAMECloaked &&
					ev.Status != StatusRebindBlocked && ev.Status != StatusThreatBlocked && ev.Status != StatusRateLimited {
					continue
				}
			case "cached":
				if ev.Status != StatusCached && ev.Status != StatusStaleCached {
					continue
				}
			case "allowed":
				if ev.Status != StatusAllowed && ev.Status != StatusRewritten && ev.Status != StatusThreatAlert {
					continue
				}
			default:
				if string(ev.Status) != statusFilter {
					continue
				}
			}
		}
		if search != "" {
			if !strings.Contains(strings.ToLower(ev.Domain), search) &&
				!strings.Contains(strings.ToLower(ev.ClientIP), search) &&
				!strings.Contains(strings.ToLower(ev.Reason), search) &&
				!strings.Contains(strings.ToLower(ev.Rule), search) {
				continue
			}
		}
		out = append(out, ev)
	}
	return out
}

// Threats returns newest-first security shield events.
func (s *Store) Threats(limit int) []QueryEvent {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]QueryEvent, 0, min(limit, len(s.threats)))
	for i := len(s.threats) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, s.threats[i])
	}
	return out
}

// Summary computes aggregated statistics for the Web UI and API.
func (s *Store) Summary() Summary {
	s.mu.RLock()
	defer s.mu.RUnlock()

	blockPct := 0.0
	cachePct := 0.0
	avgLat := 0.0
	if s.total > 0 {
		blockPct = math.Round(float64(s.blocked)/float64(s.total)*1000) / 10
		cachePct = math.Round(float64(s.cached)/float64(s.total)*1000) / 10
		avgLat = math.Round((s.totalLatMs/float64(s.total))*100) / 100
	}

	nowMin := time.Now().Unix() / 60
	timeline := make([]TimeBucket, 0, 24)
	for m := nowMin - 23; m <= nowMin; m++ {
		if b, ok := s.buckets[m]; ok {
			timeline = append(timeline, *b)
		} else {
			timeline = append(timeline, TimeBucket{Minute: time.Unix(m*60, 0).Format("15:04")})
		}
	}

	allowed := uint64(0)
	if s.total > s.blocked {
		allowed = s.total - s.blocked
	}

	return Summary{
		UptimeSeconds:   int64(time.Since(s.startedAt).Seconds()),
		TotalQueries:    s.total,
		AllowedQueries:  allowed,
		BlockedQueries:  s.blocked,
		CachedQueries:   s.cached,
		Rewritten:       s.rewritten,
		ThreatsDetected: s.threatCount,
		CNAMEUncloaked:  s.cnameBlocked,
		RebindsBlocked:  s.rebindCount,
		RateLimited:     s.rateLimited,
		BlockPercent:    blockPct,
		CachePercent:    cachePct,
		AvgLatencyMs:    avgLat,
		TopBlocked:      topN(s.blockCounts, 10),
		TopDomains:      topN(s.domainCounts, 10),
		TopClients:      topN(s.clientCounts, 10),
		Timeline:        timeline,
	}
}

// Reset clears query logs and counters.
func (s *Store) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = s.events[:0]
	s.threats = s.threats[:0]
	s.total = 0
	s.blocked = 0
	s.cached = 0
	s.rewritten = 0
	s.threatCount = 0
	s.cnameBlocked = 0
	s.rebindCount = 0
	s.rateLimited = 0
	s.totalLatMs = 0
	s.domainCounts = make(map[string]uint64)
	s.blockCounts = make(map[string]uint64)
	s.clientCounts = make(map[string]uint64)
	s.clientBlocked = make(map[string]uint64)
	s.buckets = make(map[int64]*TimeBucket)
}

// PrometheusMetrics renders standard Prometheus / OpenMetrics exposition text.
func (s *Store) PrometheusMetrics(cacheEntries int, ruleCount int) string {
	sum := s.Summary()
	var b strings.Builder
	b.WriteString("# HELP shielddns_queries_total Total DNS queries processed by ShieldDNS.\n")
	b.WriteString("# TYPE shielddns_queries_total counter\n")
	fmt.Fprintf(&b, "shielddns_queries_total %d\n", sum.TotalQueries)

	b.WriteString("# HELP shielddns_queries_blocked_total Total DNS queries blocked.\n")
	b.WriteString("# TYPE shielddns_queries_blocked_total counter\n")
	fmt.Fprintf(&b, "shielddns_queries_blocked_total %d\n", sum.BlockedQueries)

	b.WriteString("# HELP shielddns_queries_cached_total Total DNS queries served from cache.\n")
	b.WriteString("# TYPE shielddns_queries_cached_total counter\n")
	fmt.Fprintf(&b, "shielddns_queries_cached_total %d\n", sum.CachedQueries)

	b.WriteString("# HELP shielddns_queries_rewritten_total Total DNS queries answered by local rewrites.\n")
	b.WriteString("# TYPE shielddns_queries_rewritten_total counter\n")
	fmt.Fprintf(&b, "shielddns_queries_rewritten_total %d\n", sum.Rewritten)

	b.WriteString("# HELP shielddns_threats_detected_total Total security threats detected (CNAME cloaking, rebinding, DGA, tunneling).\n")
	b.WriteString("# TYPE shielddns_threats_detected_total counter\n")
	fmt.Fprintf(&b, "shielddns_threats_detected_total %d\n", sum.ThreatsDetected)

	b.WriteString("# HELP shielddns_cname_uncloaked_total Total CNAME-cloaked trackers blocked.\n")
	b.WriteString("# TYPE shielddns_cname_uncloaked_total counter\n")
	fmt.Fprintf(&b, "shielddns_cname_uncloaked_total %d\n", sum.CNAMEUncloaked)

	b.WriteString("# HELP shielddns_rebinding_blocked_total Total DNS rebinding attempts blocked.\n")
	b.WriteString("# TYPE shielddns_rebinding_blocked_total counter\n")
	fmt.Fprintf(&b, "shielddns_rebinding_blocked_total %d\n", sum.RebindsBlocked)

	b.WriteString("# HELP shielddns_rate_limited_total Total DNS queries throttled by per-client rate limiting.\n")
	b.WriteString("# TYPE shielddns_rate_limited_total counter\n")
	fmt.Fprintf(&b, "shielddns_rate_limited_total %d\n", sum.RateLimited)

	b.WriteString("# HELP shielddns_cache_entries Current number of entries in the DNS cache.\n")
	b.WriteString("# TYPE shielddns_cache_entries gauge\n")
	fmt.Fprintf(&b, "shielddns_cache_entries %d\n", cacheEntries)

	b.WriteString("# HELP shielddns_filter_rules Current number of loaded block rules.\n")
	b.WriteString("# TYPE shielddns_filter_rules gauge\n")
	fmt.Fprintf(&b, "shielddns_filter_rules %d\n", ruleCount)

	b.WriteString("# HELP shielddns_avg_latency_ms Average DNS query latency in milliseconds.\n")
	b.WriteString("# TYPE shielddns_avg_latency_ms gauge\n")
	fmt.Fprintf(&b, "shielddns_avg_latency_ms %.2f\n", sum.AvgLatencyMs)

	return b.String()
}

func topN(m map[string]uint64, n int) []TopItem {
	items := make([]TopItem, 0, len(m))
	for k, v := range m {
		items = append(items, TopItem{Name: k, Count: v})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Count != items[j].Count {
			return items[i].Count > items[j].Count
		}
		return items[i].Name < items[j].Name
	})
	if len(items) > n {
		items = items[:n]
	}
	return items
}

const maxTrackedCounterKeys = 10000

func incrementBoundedCounter(m map[string]uint64, key string) {
	if _, exists := m[key]; exists {
		m[key]++
		return
	}
	if len(m) >= maxTrackedCounterKeys {
		pruned := 0
		for k, v := range m {
			if v <= 1 {
				delete(m, k)
				pruned++
			}
		}
		if pruned == 0 && len(m) >= maxTrackedCounterKeys {
			return
		}
	}
	m[key] = 1
}
