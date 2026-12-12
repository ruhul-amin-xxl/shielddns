package analytics

import (
	"strings"
	"testing"
	"time"
)

func TestStoreRecordingFilteringMetricsAndReset(t *testing.T) {
	store := NewStore(3)
	now := time.Now()

	store.Record(QueryEvent{
		Timestamp: now,
		ClientIP:  "192.168.1.10",
		Protocol:  "udp",
		Domain:    "ads.doubleclick.net",
		QType:     "A",
		Status:    StatusBlocked,
		Reason:    "blocklist",
		LatencyMs: 0.4,
	})
	store.Record(QueryEvent{
		Timestamp: now,
		ClientIP:  "192.168.1.10",
		Protocol:  "udp",
		Domain:    "metrics.shop.example",
		QType:     "A",
		Status:    StatusCNAMECloaked,
		Reason:    "cname-cloaking",
		LatencyMs: 2.1,
	})
	store.Record(QueryEvent{
		Timestamp: now,
		ClientIP:  "192.168.1.20",
		Protocol:  "doh",
		Domain:    "example.com",
		QType:     "A",
		Status:    StatusCached,
		Reason:    "cache-hit",
		LatencyMs: 0.2,
	})
	// 4th event should evict the oldest from the capacity-3 ring buffer.
	store.Record(QueryEvent{
		Timestamp: now,
		ClientIP:  "192.168.1.30",
		Protocol:  "tcp",
		Domain:    "rebind.evil.example",
		QType:     "A",
		Status:    StatusRebindBlocked,
		Reason:    "dns-rebinding",
		LatencyMs: 1.5,
	})

	sum := store.Summary()
	if sum.TotalQueries != 4 {
		t.Fatalf("expected 4 total queries, got %d", sum.TotalQueries)
	}
	if sum.BlockedQueries != 3 || sum.CNAMEUncloaked != 1 || sum.RebindsBlocked != 1 || sum.CachedQueries != 1 {
		t.Fatalf("unexpected summary counters: %+v", sum)
	}
	if len(sum.Timeline) != 24 {
		t.Fatalf("expected 24 timeline buckets, got %d", len(sum.Timeline))
	}

	// Ring buffer kept newest 3 events in newest-first order
	all := store.QueryLog("", "all", 10)
	if len(all) != 3 || all[0].Domain != "rebind.evil.example" {
		t.Fatalf("unexpected query log ring buffer: %+v", all)
	}

	// blocked_any filter
	blocked := store.QueryLog("", "blocked_any", 10)
	if len(blocked) != 2 {
		t.Fatalf("expected 2 blocked_any events in ring buffer, got %d", len(blocked))
	}

	// Threats feed
	threats := store.Threats(10)
	if len(threats) != 2 || threats[0].Status != StatusRebindBlocked {
		t.Fatalf("unexpected threats feed: %+v", threats)
	}

	// Prometheus metrics
	prom := store.PrometheusMetrics(42, 1234)
	for _, want := range []string{
		"shielddns_queries_total 4",
		"shielddns_queries_blocked_total 3",
		"shielddns_cache_entries 42",
		"shielddns_filter_rules 1234",
	} {
		if !strings.Contains(prom, want) {
			t.Fatalf("Prometheus output missing %q:\n%s", want, prom)
		}
	}

	store.Reset()
	if store.Summary().TotalQueries != 0 || len(store.QueryLog("", "all", 10)) != 0 {
		t.Fatalf("Reset did not clear store cleanly")
	}
}
