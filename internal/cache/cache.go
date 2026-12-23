package cache

import (
	"container/list"
	"sync"
	"time"

	"github.com/ruhul-amin-xxl/shielddns/internal/config"
	"github.com/ruhul-amin-xxl/shielddns/internal/dnsmsg"
)

// LookupStatus indicates whether a cache lookup hit fresh, hit stale, or missed.
type LookupStatus int

const (
	Miss LookupStatus = iota
	Hit
	Stale
)

type cacheKey struct {
	domain string
	qtype  uint16
}

type entry struct {
	key        cacheKey
	wire       []byte
	expiresAt  time.Time
	staleUntil time.Time
	rcode      uint16
}

// Stats captures cache performance metrics.
type Stats struct {
	Entries   int     `json:"entries"`
	MaxSize   int     `json:"maxSize"`
	Hits      uint64  `json:"hits"`
	StaleHits uint64  `json:"staleHits"`
	Misses    uint64  `json:"misses"`
	Evictions uint64  `json:"evictions"`
	HitRate   float64 `json:"hitRate"`
}

// Cache is a thread-safe LRU DNS response cache with optional Serve-Stale support.
type Cache struct {
	mu      sync.Mutex
	cfg     config.CacheConfig
	items   map[cacheKey]*list.Element
	order   *list.List
	hits    uint64
	stales  uint64
	misses  uint64
	evicts  uint64
	nowFunc func() time.Time
}

// New creates a new DNS cache from CacheConfig.
func New(cfg config.CacheConfig) *Cache {
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = 10000
	}
	return &Cache{
		cfg:     cfg,
		items:   make(map[cacheKey]*list.Element, minInt(cfg.MaxEntries, 1024)),
		order:   list.New(),
		nowFunc: time.Now,
	}
}

// Get fetches a cached DNS wire response with its Transaction ID rewritten to reqID.
func (c *Cache) Get(domain string, qtype uint16, reqID uint16) ([]byte, uint16, LookupStatus) {
	if !c.cfg.Enabled {
		return nil, 0, Miss
	}
	key := cacheKey{domain: dnsmsg.NormalizeDomain(domain), qtype: qtype}

	c.mu.Lock()
	defer c.mu.Unlock()

	el, ok := c.items[key]
	if !ok {
		c.misses++
		return nil, 0, Miss
	}
	ent := el.Value.(*entry)
	now := c.nowFunc()

	if now.Before(ent.expiresAt) {
		c.order.MoveToFront(el)
		c.hits++
		return dnsmsg.RewriteID(ent.wire, reqID), ent.rcode, Hit
	}

	if c.cfg.ServeStale && now.Before(ent.staleUntil) {
		c.order.MoveToFront(el)
		c.stales++
		return dnsmsg.RewriteID(ent.wire, reqID), ent.rcode, Stale
	}

	// Expired past stale window; evict lazily.
	c.order.Remove(el)
	delete(c.items, key)
	c.misses++
	return nil, 0, Miss
}

// Put stores a DNS wire response respecting MinTTL, MaxTTL, and Serve-Stale window.
func (c *Cache) Put(domain string, qtype uint16, rcode uint16, ttl uint32, wire []byte) {
	if !c.cfg.Enabled || len(wire) < 12 {
		return
	}
	if ttl < c.cfg.MinTTLSeconds {
		ttl = c.cfg.MinTTLSeconds
	}
	if c.cfg.MaxTTLSeconds > 0 && ttl > c.cfg.MaxTTLSeconds {
		ttl = c.cfg.MaxTTLSeconds
	}
	if ttl == 0 {
		return
	}

	now := c.nowFunc()
	exp := now.Add(time.Duration(ttl) * time.Second)
	staleUntil := exp
	if c.cfg.ServeStale && c.cfg.StaleTTLSeconds > 0 {
		staleUntil = exp.Add(time.Duration(c.cfg.StaleTTLSeconds) * time.Second)
	}

	key := cacheKey{domain: dnsmsg.NormalizeDomain(domain), qtype: qtype}
	ent := &entry{
		key:        key,
		wire:       append([]byte(nil), wire...),
		expiresAt:  exp,
		staleUntil: staleUntil,
		rcode:      rcode,
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if el, exists := c.items[key]; exists {
		el.Value = ent
		c.order.MoveToFront(el)
		return
	}

	if c.order.Len() >= c.cfg.MaxEntries {
		back := c.order.Back()
		if back != nil {
			old := back.Value.(*entry)
			delete(c.items, old.key)
			c.order.Remove(back)
			c.evicts++
		}
	}

	el := c.order.PushFront(ent)
	c.items[key] = el
}

// Flush removes all cached entries.
func (c *Cache) Flush() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.items = make(map[cacheKey]*list.Element, minInt(c.cfg.MaxEntries, 1024))
	c.order.Init()
}

// UpdateConfig updates cache settings (enabled flag and max entries) live.
func (c *Cache) UpdateConfig(cfg config.CacheConfig) {
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = 10000
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cfg = cfg
	for c.order.Len() > c.cfg.MaxEntries {
		back := c.order.Back()
		if back == nil {
			break
		}
		old := back.Value.(*entry)
		delete(c.items, old.key)
		c.order.Remove(back)
		c.evicts++
	}
}

// Stats returns a point-in-time snapshot of cache telemetry.
func (c *Cache) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	total := c.hits + c.stales + c.misses
	rate := 0.0
	if total > 0 {
		rate = float64(c.hits+c.stales) / float64(total) * 100.0
	}
	return Stats{
		Entries:   c.order.Len(),
		MaxSize:   c.cfg.MaxEntries,
		Hits:      c.hits,
		StaleHits: c.stales,
		Misses:    c.misses,
		Evictions: c.evicts,
		HitRate:   rate,
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
