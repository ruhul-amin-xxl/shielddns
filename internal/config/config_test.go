package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadSaveAndClone(t *testing.T) {
	dir := t.TempDir()
	cfg, err := Load(dir, "")
	if err != nil {
		t.Fatalf("Load default failed: %v", err)
	}
	cfg.CustomRules = []string{"||ads.test^"}
	cfg.Clients = []ClientProfile{
		{
			Name:            "kids",
			CIDRs:           []string{"192.168.1.50", "10.0.0.0/24"},
			BlockedServices: []string{"tiktok"},
			Schedules: []ScheduleRule{
				{Name: "bedtime", Start: "22:00", End: "07:00", Services: []string{"youtube"}, Enabled: true},
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	if err := cfg.Save(); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	// Verify second Save atomically overwrites existing file on all OSes (including Windows)
	cfg.CustomRules = []string{"||ads.test^", "||ads2.test^"}
	if err := cfg.Save(); err != nil {
		t.Fatalf("Second Save overwrite failed: %v", err)
	}

	reloaded, err := Load(dir, filepath.Join(dir, DefaultConfigFile))
	if err != nil {
		t.Fatalf("Load saved config failed: %v", err)
	}
	if len(reloaded.CustomRules) != 2 || reloaded.CustomRules[0] != "||ads.test^" {
		t.Fatalf("unexpected CustomRules after reload: %+v", reloaded.CustomRules)
	}

	// Verify Clone deep-copies slices so mutating clone never mutates original
	cloned := reloaded.Clone()
	cloned.CustomRules[0] = "||mutated.test^"
	cloned.Clients[0].CIDRs[0] = "127.0.0.1"
	cloned.Clients[0].Schedules[0].Services[0] = "reddit"
	if reloaded.CustomRules[0] != "||ads.test^" {
		t.Fatalf("Clone shared CustomRules slice")
	}
	if reloaded.Clients[0].CIDRs[0] != "192.168.1.50" {
		t.Fatalf("Clone shared Clients CIDRs slice")
	}
	if reloaded.Clients[0].Schedules[0].Services[0] != "youtube" {
		t.Fatalf("Clone shared Clients Schedules Services slice")
	}
}

func TestValidateRejectsInvalidConfigs(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{
			name:   "invalid upstream strategy",
			mutate: func(c *Config) { c.UpstreamStrategy = "magic" },
		},
		{
			name:   "invalid block mode",
			mutate: func(c *Config) { c.BlockMode = "drop" },
		},
		{
			name:   "invalid threat detector",
			mutate: func(c *Config) { c.Security.ThreatDetector = "explode" },
		},
		{
			name:   "invalid client CIDR",
			mutate: func(c *Config) { c.Clients = []ClientProfile{{Name: "bad", CIDRs: []string{"999.999.0.0/24"}}} },
		},
		{
			name:   "invalid schedule time",
			mutate: func(c *Config) { c.Schedules = []ScheduleRule{{Name: "bad", Start: "25:00", End: "07:00"}} },
		},
		{
			name:   "invalid rewrite type",
			mutate: func(c *Config) { c.Rewrites = []RewriteRule{{Domain: "a.local", Type: "SRV", Answer: "1.2.3.4"}} },
		},
		{
			name:   "invalid IPv4 for A rewrite",
			mutate: func(c *Config) { c.Rewrites = []RewriteRule{{Domain: "a.local", Type: "A", Answer: "not-an-ip"}} },
		},
		{
			name:   "IPv4 supplied for AAAA rewrite",
			mutate: func(c *Config) { c.Rewrites = []RewriteRule{{Domain: "a.local", Type: "AAAA", Answer: "192.168.1.1"}} },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			tc.mutate(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func TestLoadMergesDefaultBlocklistsIntoOldConfig(t *testing.T) {
	dir := t.TempDir()
	old := `{"dnsListen":"127.0.0.1:5353","blocklists":[{"name":"Local Custom List","file":"custom-blocklist.txt","enabled":true}]}`
	if err := os.WriteFile(filepath.Join(dir, DefaultConfigFile), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	remote := 0
	for _, src := range cfg.Blocklists {
		if src.Enabled && src.URL != "" {
			remote++
		}
	}
	if remote < 3 {
		t.Fatalf("old config should gain default remote feeds, got %d remote of %d lists", remote, len(cfg.Blocklists))
	}
	if cfg.BlocklistUpdateHours != 12 || !cfg.BlockDoHCanary {
		t.Fatalf("expected 12h update + DoH canary defaults, got %dh canary=%v", cfg.BlocklistUpdateHours, cfg.BlockDoHCanary)
	}
}
