package filter

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruhul-amin-xxl/shielddns/internal/config"
)

func TestFilterPrecedenceServicesSchedulesAndClients(t *testing.T) {
	cfg := config.Default()
	cfg.CustomRules = []string{
		"||example-ads.com^",
		"@@||safe.example-ads.com^",
		"||really-bad.safe.example-ads.com^$important",
		"0.0.0.0 hosts-blocked.test",
		"*.wild-track.test",
	}
	cfg.BlockedServices = []string{"tiktok"}
	cfg.Rewrites = []config.RewriteRule{
		{Domain: "*.home.lab", Type: "A", Answer: "192.168.1.99", TTL: 60},
	}
	cfg.Clients = []config.ClientProfile{
		{
			Name:       "Kids Tablet",
			CIDRs:      []string{"192.168.1.50"},
			SafeSearch: true,
			Schedules: []config.ScheduleRule{
				{Name: "Bedtime", Start: "22:00", End: "07:00", Services: []string{"youtube"}, Enabled: true},
			},
		},
		{
			Name:           "Admin Bypass",
			CIDRs:          []string{"10.0.0.0/24"},
			BypassBlocking: true,
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Fix time at 23:30 (inside overnight 22:00–07:00 Bedtime schedule)
	eng.nowFunc = func() time.Time { return time.Date(2026, 12, 12, 23, 30, 0, 0, time.UTC) }

	// Blocklist + subdomain inheritance
	if d := eng.Evaluate("sub.example-ads.com", "192.168.1.10"); d.Action != ActionBlock {
		t.Fatalf("expected subdomain blocked, got %+v", d)
	}
	// Allowlist exception overrides blocklist
	if d := eng.Evaluate("safe.example-ads.com", "192.168.1.10"); d.Action != ActionAllow || d.Reason != "allowlist" {
		t.Fatalf("expected allowlist exception, got %+v", d)
	}
	// $important overrides allowlist
	if d := eng.Evaluate("really-bad.safe.example-ads.com", "192.168.1.10"); d.Action != ActionBlock || d.Reason != "important-rule" {
		t.Fatalf("expected $important block, got %+v", d)
	}
	// Hosts & wildcard formats
	if d := eng.Evaluate("hosts-blocked.test", "192.168.1.10"); d.Action != ActionBlock {
		t.Fatalf("expected hosts rule block, got %+v", d)
	}
	if d := eng.Evaluate("a.b.wild-track.test", "192.168.1.10"); d.Action != ActionBlock {
		t.Fatalf("expected wildcard rule block, got %+v", d)
	}
	// Global service blocker
	if d := eng.Evaluate("www.tiktok.com", "192.168.1.10"); d.Action != ActionBlock || d.Rule != "service:tiktok" {
		t.Fatalf("expected tiktok blocked, got %+v", d)
	}
	// Wildcard DNS rewrite
	if d := eng.Evaluate("grafana.home.lab", "192.168.1.10"); d.Action != ActionRewrite || d.Rewrite.Answer != "192.168.1.99" {
		t.Fatalf("expected wildcard rewrite, got %+v", d)
	}
	// Kids Tablet: SafeSearch + Overnight Bedtime schedule blocks YouTube during bedtime,
	// and enforces Restricted SafeSearch YouTube outside bedtime.
	if d := eng.Evaluate("www.google.com", "192.168.1.50"); d.Action != ActionRewrite || d.Reason != "safesearch" {
		t.Fatalf("expected SafeSearch rewrite for Kids Tablet, got %+v", d)
	}
	if d := eng.Evaluate("www.youtube.com", "192.168.1.50"); d.Action != ActionBlock || d.Rule != "service:youtube" {
		t.Fatalf("expected youtube blocked during Kids Tablet bedtime schedule, got %+v", d)
	}
	// Daytime (14:00): Kids Tablet gets Restricted SafeSearch CNAME for YouTube
	eng.nowFunc = func() time.Time { return time.Date(2026, 12, 12, 14, 0, 0, 0, time.UTC) }
	if d := eng.Evaluate("www.youtube.com", "192.168.1.50"); d.Action != ActionRewrite || d.Reason != "safesearch" {
		t.Fatalf("expected SafeSearch rewrite for youtube during daytime, got %+v", d)
	}
	eng.nowFunc = func() time.Time { return time.Date(2026, 12, 12, 23, 30, 0, 0, time.UTC) }
	// Adult IP at 23:30 should NOT be blocked by Kids Tablet bedtime schedule
	if d := eng.Evaluate("m.youtube.com", "192.168.1.10"); d.Action != ActionAllow {
		t.Fatalf("expected youtube allowed for non-kids IP, got %+v", d)
	}
	// Admin CIDR bypasses ad blocking (still gets rewrites)
	if d := eng.Evaluate("doubleclick.net", "10.0.0.42"); d.Action != ActionAllow || d.Reason != "bypassed" {
		t.Fatalf("expected Admin CIDR bypass, got %+v", d)
	}

	// Global pause suspends blocking temporarily
	eng.Pause(5 * time.Minute)
	if d := eng.Evaluate("doubleclick.net", "192.168.1.10"); d.Action != ActionAllow {
		t.Fatalf("expected paused engine to allow, got %+v", d)
	}
	eng.Pause(0)
	if d := eng.Evaluate("doubleclick.net", "192.168.1.10"); d.Action != ActionBlock {
		t.Fatalf("expected resumed engine to block, got %+v", d)
	}
}

func TestRemoteBlocklistRetainedAcrossNonFetchReloads(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("||remote-tracker.example^\n"))
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Blocklists = []config.BlocklistSource{
		{Name: "Remote Feed", URL: srv.URL, Enabled: true},
	}

	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Reload(context.Background(), cfg, true); err != nil {
		t.Fatalf("remote Reload failed: %v", err)
	}
	if d := eng.Evaluate("sub.remote-tracker.example", "127.0.0.1"); d.Action != ActionBlock {
		t.Fatalf("expected remote blocklist domain blocked, got %+v", d)
	}

	// Simulate MutateConfig reload (fetchRemote=false) when adding a custom rule:
	// previously fetched remote blocklist rules must remain active!
	cfg.CustomRules = []string{"||extra-custom.example^"}
	if err := eng.Reload(context.Background(), cfg, false); err != nil {
		t.Fatalf("cached Reload failed: %v", err)
	}
	if d := eng.Evaluate("sub.remote-tracker.example", "127.0.0.1"); d.Action != ActionBlock {
		t.Fatalf("remote blocklist rule was lost after non-fetch Reload: %+v", d)
	}
	if d := eng.Evaluate("extra-custom.example", "127.0.0.1"); d.Action != ActionBlock {
		t.Fatalf("custom rule not applied: %+v", d)
	}
}

func TestDoHCanaryAndParserEdgeCases(t *testing.T) {
	cfg := config.Default()
	if len(cfg.Blocklists) < 3 {
		t.Fatalf("default config must enable large remote blocklists, got %d", len(cfg.Blocklists))
	}
	if cfg.BlocklistUpdateHours != 12 {
		t.Fatalf("expected 12h blocklist auto-update, got %d", cfg.BlocklistUpdateHours)
	}
	cfg.CustomRules = []string{
		"||should-not-block.example^$badfilter",
		".leading-dot.example^",
	}
	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if d := eng.Evaluate("use-application-dns.net", "192.168.1.10"); d.Action != ActionBlock || d.Reason != "doh-canary" {
		t.Fatalf("expected DoH canary blocked, got %+v", d)
	}
	if d := eng.Evaluate("dns.google", "192.168.1.10"); d.Action != ActionBlock {
		t.Fatalf("expected known DoH provider blocked, got %+v", d)
	}
	if d := eng.Evaluate("should-not-block.example", "192.168.1.10"); d.Action != ActionAllow {
		t.Fatalf("$badfilter rule must not block, got %+v", d)
	}
	if d := eng.Evaluate("www.leading-dot.example", "192.168.1.10"); d.Action != ActionBlock {
		t.Fatalf("leading-dot rule should block subdomains, got %+v", d)
	}
}
