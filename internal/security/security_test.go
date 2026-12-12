package security

import (
	"net"
	"testing"
	"time"

	"github.com/ruhul-amin-xxl/shielddns/internal/config"
)

func TestThreatAnalyzerTunnelingDGAAndBenign(t *testing.T) {
	cfg := config.Default().Security

	// High-entropy DNS tunneling payload
	rep := AnalyzeDomain("a9f8e7d6c5b4a3928172635443322110ffeeddccbb.exfil.evil.com", cfg)
	if !rep.Suspicious || rep.Category != "dns-tunneling" {
		t.Fatalf("expected dns-tunneling detection, got %+v", rep)
	}

	// Excessive subdomain depth
	repDepth := AnalyzeDomain("a.b.c.d.e.f.g.h.tunnel.net", cfg)
	if !repDepth.Suspicious || repDepth.Category != "dns-tunneling" {
		t.Fatalf("expected depth tunneling detection, got %+v", repDepth)
	}

	// DGA-like domain (high entropy, low vowels)
	repDGA := AnalyzeDomain("xkq7z9v2m4p8w3j6f5b1n.com", cfg)
	if !repDGA.Suspicious || repDGA.Category != "dga" {
		t.Fatalf("expected DGA detection, got %+v", repDGA)
	}

	// Normal & CDN domains must NOT false-positive
	for _, benign := range []string{"github.com", "api.openai.com", "d1a2b3c4d5e6f7g8.cloudfront.net", "1.1.1.1.in-addr.arpa"} {
		if r := AnalyzeDomain(benign, cfg); r.Suspicious {
			t.Errorf("false positive on benign domain %q: %+v", benign, r)
		}
	}
}

func TestRebindingGuard(t *testing.T) {
	exempt := []string{"*.home.lab", "plex.direct"}

	if ip, blocked := CheckRebinding("evil.example.com", []net.IP{net.ParseIP("192.168.1.1")}, exempt); !blocked || ip.String() != "192.168.1.1" {
		t.Fatalf("expected rebinding block on RFC1918 IP")
	}
	if _, blocked := CheckRebinding("evil.example.com", []net.IP{net.ParseIP("127.0.0.1")}, exempt); !blocked {
		t.Fatalf("expected rebinding block on loopback IP")
	}
	if _, blocked := CheckRebinding("nas.home.lab", []net.IP{net.ParseIP("192.168.1.50")}, exempt); blocked {
		t.Fatalf("exempt *.home.lab should not trigger rebinding block")
	}
	if _, blocked := CheckRebinding("example.com", []net.IP{net.ParseIP("93.184.216.34")}, exempt); blocked {
		t.Fatalf("public IP should not trigger rebinding block")
	}
}

func TestRateLimiter(t *testing.T) {
	now := time.Now()
	rl := NewRateLimiter(5) // burst = 10
	rl.nowFunc = func() time.Time { return now }

	allowed := 0
	for i := 0; i < 15; i++ {
		if rl.Allow("192.168.1.20", 0) {
			allowed++
		}
	}
	if allowed != 10 {
		t.Fatalf("expected burst of 10 allowed, got %d", allowed)
	}
	// Refill after 1 second -> 5 more tokens
	now = now.Add(time.Second)
	if !rl.Allow("192.168.1.20", 0) {
		t.Fatalf("expected token refill after 1s")
	}
}
