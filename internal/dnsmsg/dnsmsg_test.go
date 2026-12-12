package dnsmsg

import (
	"net"
	"testing"
)

func TestPackParseRoundTrip(t *testing.T) {
	q := NewQuery(0x1234, "Example.COM.", TypeA)
	resp := NewResponse(q, RCodeNoError)
	resp.AddCNAME("example.com", 120, "cdn.example.net")
	resp.AddA("cdn.example.net", 60, net.ParseIP("93.184.216.34"))
	resp.AddAAAA("cdn.example.net", 90, net.ParseIP("2606:2800:220:1:248:1893:25c8:1946"))
	resp.AddTXT("example.com", 300, "v=spf1 -all")

	wire, err := resp.Pack()
	if err != nil {
		t.Fatalf("Pack failed: %v", err)
	}

	parsed, err := Parse(wire)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if parsed.Header.ID != 0x1234 || !parsed.Header.IsResponse() || parsed.Header.RCode() != RCodeNoError {
		t.Fatalf("header mismatch: %+v", parsed.Header)
	}
	if len(parsed.Questions) != 1 || parsed.Questions[0].Name != "example.com" {
		t.Fatalf("question mismatch: %+v", parsed.Questions)
	}
	cnames := parsed.ExtractCNAMEs()
	if len(cnames) != 1 || cnames[0] != "cdn.example.net" {
		t.Fatalf("ExtractCNAMEs = %v", cnames)
	}
	ips := parsed.ExtractIPs()
	if len(ips) != 2 || ips[0].String() != "93.184.216.34" {
		t.Fatalf("ExtractIPs = %v", ips)
	}
	if ttl := parsed.MinTTL(300); ttl != 60 {
		t.Fatalf("MinTTL = %d, want 60", ttl)
	}

	rewritten := RewriteID(wire, 0xABCD)
	p2, err := Parse(rewritten)
	if err != nil || p2.Header.ID != 0xABCD {
		t.Fatalf("RewriteID failed: err=%v id=%x", err, p2.Header.ID)
	}
}

func TestCompressionPointerLoopProtection(t *testing.T) {
	// Malicious DNS packet whose question name points to itself at offset 12 (0xC00C)
	bad := []byte{
		0x00, 0x01, 0x01, 0x00,
		0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xC0, 0x0C, // self-referencing compression pointer!
		0x00, 0x01, 0x00, 0x01,
	}
	if _, err := Parse(bad); err == nil {
		t.Fatalf("expected error on self-referencing compression pointer")
	}
	if _, err := Parse([]byte{1, 2, 3}); err == nil {
		t.Fatalf("expected error on short packet")
	}
}
