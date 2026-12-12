package cache

import (
	"net"
	"testing"
	"time"

	"github.com/ruhul-amin-xxl/shielddns/internal/config"
	"github.com/ruhul-amin-xxl/shielddns/internal/dnsmsg"
)

func TestCacheHitStaleAndEviction(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	c := New(config.CacheConfig{
		Enabled:         true,
		MaxEntries:      2,
		MinTTLSeconds:   10,
		MaxTTLSeconds:   300,
		ServeStale:      true,
		StaleTTLSeconds: 60,
	})
	c.nowFunc = func() time.Time { return now }

	mkWire := func(domain string) []byte {
		q := dnsmsg.NewQuery(1, domain, dnsmsg.TypeA)
		r := dnsmsg.NewResponse(q, dnsmsg.RCodeNoError)
		r.AddA(domain, 30, net.ParseIP("1.2.3.4"))
		w, _ := r.Pack()
		return w
	}

	c.Put("a.com", dnsmsg.TypeA, dnsmsg.RCodeNoError, 30, mkWire("a.com"))
	c.Put("b.com", dnsmsg.TypeA, dnsmsg.RCodeNoError, 30, mkWire("b.com"))

	// Fresh hit with Transaction ID rewritten
	wire, rc, st := c.Get("a.com", dnsmsg.TypeA, 0x7777)
	if st != Hit || rc != dnsmsg.RCodeNoError {
		t.Fatalf("expected fresh Hit, got status=%v rcode=%v", st, rc)
	}
	p, err := dnsmsg.Parse(wire)
	if err != nil || p.Header.ID != 0x7777 {
		t.Fatalf("expected ID 0x7777, got err=%v id=%x", err, p.Header.ID)
	}

	// LRU eviction: a.com was just touched, so adding c.com evicts b.com
	c.Put("c.com", dnsmsg.TypeA, dnsmsg.RCodeNoError, 30, mkWire("c.com"))
	if _, _, st := c.Get("b.com", dnsmsg.TypeA, 1); st != Miss {
		t.Fatalf("expected b.com to be evicted, got %v", st)
	}

	// Advance past TTL (30s) into Serve-Stale window (30s..90s)
	now = now.Add(45 * time.Second)
	if _, _, st := c.Get("a.com", dnsmsg.TypeA, 2); st != Stale {
		t.Fatalf("expected Stale hit, got %v", st)
	}

	// Advance past stale window -> Miss
	now = now.Add(60 * time.Second)
	if _, _, st := c.Get("a.com", dnsmsg.TypeA, 3); st != Miss {
		t.Fatalf("expected Miss past stale window, got %v", st)
	}
}
