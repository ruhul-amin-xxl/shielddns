package engine

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/ruhul-amin-xxl/shielddns/internal/analytics"
	"github.com/ruhul-amin-xxl/shielddns/internal/config"
	"github.com/ruhul-amin-xxl/shielddns/internal/dnsmsg"
)

// startMockUpstream runs a real local UDP DNS upstream returning programmable records
// (normal A, CNAME-cloaked tracker, and DNS-rebinding private IP).
func startMockUpstream(t *testing.T) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, remote, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			req, perr := dnsmsg.Parse(buf[:n])
			if perr != nil || len(req.Questions) == 0 {
				continue
			}
			q := req.Questions[0]
			resp := dnsmsg.NewResponse(req, dnsmsg.RCodeNoError)
			switch dnsmsg.NormalizeDomain(q.Name) {
			case "clean.example.org":
				resp.AddA(q.Name, 120, net.ParseIP("93.184.216.34"))
			case "metrics.shop.example":
				// CNAME cloaking into a blocked ad-network domain!
				resp.AddCNAME(q.Name, 120, "collector.doubleclick.net")
				resp.AddA("collector.doubleclick.net", 120, net.ParseIP("198.51.100.7"))
			case "rebind.evil.example":
				// DNS rebinding attack pointing a public domain to router LAN IP!
				resp.AddA(q.Name, 60, net.ParseIP("192.168.1.1"))
			case "forcesafesearch.google.com":
				resp.AddA(q.Name, 300, net.ParseIP("216.239.38.120"))
			default:
				resp.AddA(q.Name, 60, net.ParseIP("203.0.113.10"))
			}
			wire, _ := resp.Pack()
			_, _ = pc.WriteTo(wire, remote)
		}
	}()
	return pc.LocalAddr().String(), func() {
		_ = pc.Close()
		<-done
	}
}

func TestEndToEndUDPAndTCPEngineSecurityFeatures(t *testing.T) {
	upAddr, stopUp := startMockUpstream(t)
	defer stopUp()

	cfg := config.Default()
	cfg.Upstreams = []string{"udp://" + upAddr}
	cfg.Rewrites = []config.RewriteRule{
		{Domain: "*.home.lab", Type: "A", Answer: "192.168.10.5", TTL: 300},
		{Domain: "alias.home.lab", Type: "CNAME", Answer: "grafana.home.lab", TTL: 300},
	}
	cfg.Security.SafeSearch = true
	cfg.Security.RateLimitQPS = 100
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	eng, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	readyCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- eng.ServeDNS(ctx, "127.0.0.1:0", true, readyCh)
	}()
	defer func() {
		cancel()
		<-errCh
	}()

	dnsAddr := <-readyCh

	// 1. Blocked domain via real UDP -> 0.0.0.0
	resp := udpQuery(t, dnsAddr, "ads.doubleclick.net", dnsmsg.TypeA)
	if ips := resp.ExtractIPs(); len(ips) != 1 || ips[0].String() != "0.0.0.0" {
		t.Fatalf("expected 0.0.0.0 block response, got %v", ips)
	}

	// 2. Wildcard local DNS rewrite via real TCP -> 192.168.10.5
	respTCP := tcpQuery(t, dnsAddr, "grafana.home.lab", dnsmsg.TypeA)
	if ips := respTCP.ExtractIPs(); len(ips) != 1 || ips[0].String() != "192.168.10.5" {
		t.Fatalf("expected TCP wildcard rewrite 192.168.10.5, got %v", ips)
	}

	// 2b. Local CNAME rewrite & SafeSearch CNAME rewrite both chase CNAME target and include terminal A record
	respAlias := udpQuery(t, dnsAddr, "alias.home.lab", dnsmsg.TypeA)
	if cnames, ips := respAlias.ExtractCNAMEs(), respAlias.ExtractIPs(); len(cnames) != 1 || cnames[0] != "grafana.home.lab" || len(ips) != 1 || ips[0].String() != "192.168.10.5" {
		t.Fatalf("expected local CNAME + chased A record, got cnames=%v ips=%v", cnames, ips)
	}
	respSafe := udpQuery(t, dnsAddr, "www.google.com", dnsmsg.TypeA)
	if cnames, ips := respSafe.ExtractCNAMEs(), respSafe.ExtractIPs(); len(cnames) != 1 || cnames[0] != "forcesafesearch.google.com" || len(ips) != 1 || ips[0].String() != "216.239.38.120" {
		t.Fatalf("expected SafeSearch CNAME + chased upstream A 216.239.38.120, got cnames=%v ips=%v", cnames, ips)
	}

	// 2c. Malformed packet preserves client's 2-byte Transaction ID in FORMERR response
	malformed := []byte{0xBE, 0xEF, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C}
	errWire, _ := eng.HandleDNSWire(ctx, malformed, "127.0.0.1", "udp")
	if parsedErr, perr := dnsmsg.Parse(errWire); perr != nil || parsedErr.Header.ID != 0xBEEF || parsedErr.Header.RCode() != dnsmsg.RCodeFormErr {
		t.Fatalf("expected FORMERR preserving ID 0xBEEF, got err=%v msg=%+v", perr, parsedErr)
	}

	// 3. Clean domain forwarded via upstream & cached on second request
	respClean := udpQuery(t, dnsAddr, "clean.example.org", dnsmsg.TypeA)
	if ips := respClean.ExtractIPs(); len(ips) != 1 || ips[0].String() != "93.184.216.34" {
		t.Fatalf("expected upstream 93.184.216.34, got %v", ips)
	}
	respClean2 := udpQuery(t, dnsAddr, "clean.example.org", dnsmsg.TypeA)
	if ips := respClean2.ExtractIPs(); len(ips) != 1 || ips[0].String() != "93.184.216.34" {
		t.Fatalf("expected cached 93.184.216.34, got %v", ips)
	}
	if eng.Cache().Stats().Hits < 1 {
		t.Fatalf("expected at least 1 cache hit")
	}

	// 4. CNAME Cloaking Uncloaker catches metrics.shop.example -> collector.doubleclick.net
	respCNAME := udpQuery(t, dnsAddr, "metrics.shop.example", dnsmsg.TypeA)
	if ips := respCNAME.ExtractIPs(); len(ips) != 1 || ips[0].String() != "0.0.0.0" {
		t.Fatalf("expected CNAME-cloaked domain blocked with 0.0.0.0, got %v", ips)
	}

	// 5. DNS Rebinding Guard blocks rebind.evil.example -> 192.168.1.1 with REFUSED
	respRebind := udpQuery(t, dnsAddr, "rebind.evil.example", dnsmsg.TypeA)
	if respRebind.Header.RCode() != dnsmsg.RCodeRefused {
		t.Fatalf("expected REFUSED on DNS rebinding, got %s", dnsmsg.RCodeName(respRebind.Header.RCode()))
	}

	// 6. Heuristic DNS Tunneling blocked before reaching upstream
	respTunnel := udpQuery(t, dnsAddr, "a9f8e7d6c5b4a3928172635443322110ffeeddccbb.exfil.evil.com", dnsmsg.TypeA)
	if ips := respTunnel.ExtractIPs(); len(ips) != 1 || ips[0].String() != "0.0.0.0" {
		t.Fatalf("expected tunneling domain blocked, got %v", ips)
	}

	// Verify analytics recorded every security event accurately
	sum := eng.Analytics().Summary()
	if sum.CNAMEUncloaked != 1 || sum.RebindsBlocked != 1 || sum.ThreatsDetected < 3 {
		t.Fatalf("unexpected security telemetry: %+v", sum)
	}

	// Verify TestDomain diagnostic trace
	trace := eng.TestDomain("ads.doubleclick.net", "A", "127.0.0.1")
	if trace.FinalStatus != analytics.StatusBlocked {
		t.Fatalf("expected TestDomain blocked, got %+v", trace)
	}

	// Verify MutateConfig rolls back cleanly on invalid mutation
	err = eng.MutateConfig(context.Background(), func(c *config.Config) error {
		c.BlockMode = "invalid-mode"
		return nil
	}, false)
	if err == nil {
		t.Fatalf("expected MutateConfig error for invalid blockMode")
	}
	if got := eng.Config().BlockMode; got != "null-ip" {
		t.Fatalf("expected BlockMode rolled back to null-ip, got %q", got)
	}

	// Verify RFC 7766 persistent TCP connection handles multiple queries sequentially
	conn, err := net.DialTimeout("tcp", dnsAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	for _, dom := range []string{"grafana.home.lab", "ads.doubleclick.net"} {
		req := dnsmsg.NewQuery(0x7777, dom, dnsmsg.TypeA)
		wire, _ := req.Pack()
		frame := make([]byte, 2+len(wire))
		binary.BigEndian.PutUint16(frame[0:2], uint16(len(wire)))
		copy(frame[2:], wire)
		if _, err := conn.Write(frame); err != nil {
			t.Fatalf("persistent TCP write for %s failed: %v", dom, err)
		}
		var lb [2]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			t.Fatalf("persistent TCP read len for %s failed: %v", dom, err)
		}
		rb := make([]byte, binary.BigEndian.Uint16(lb[:]))
		if _, err := io.ReadFull(conn, rb); err != nil {
			t.Fatalf("persistent TCP read body for %s failed: %v", dom, err)
		}
		if _, err := dnsmsg.Parse(rb); err != nil {
			t.Fatalf("persistent TCP parse for %s failed: %v", dom, err)
		}
	}
}

func udpQuery(t *testing.T, addr, domain string, qtype uint16) *dnsmsg.Message {
	t.Helper()
	conn, err := net.DialTimeout("udp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	req := dnsmsg.NewQuery(0x4242, domain, qtype)
	wire, err := req.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(wire); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := dnsmsg.Parse(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func tcpQuery(t *testing.T, addr, domain string, qtype uint16) *dnsmsg.Message {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	req := dnsmsg.NewQuery(0x5555, domain, qtype)
	wire, err := req.Pack()
	if err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 2+len(wire))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(wire)))
	copy(frame[2:], wire)
	if _, err := conn.Write(frame); err != nil {
		t.Fatal(err)
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		t.Fatal(err)
	}
	respBuf := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
	if _, err := io.ReadFull(conn, respBuf); err != nil {
		t.Fatal(err)
	}
	parsed, err := dnsmsg.Parse(respBuf)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}
