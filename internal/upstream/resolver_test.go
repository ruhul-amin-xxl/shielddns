package upstream

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruhul-amin-xxl/shielddns/internal/dnsmsg"
)

func startDelayedUDPUpstream(t *testing.T, delay time.Duration, answerIP string) (string, func()) {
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
			pkt := append([]byte(nil), buf[:n]...)
			go func(p []byte, r net.Addr) {
				if delay > 0 {
					time.Sleep(delay)
				}
				req, err := dnsmsg.Parse(p)
				if err != nil || len(req.Questions) == 0 {
					return
				}
				resp := dnsmsg.NewResponse(req, dnsmsg.RCodeNoError)
				resp.AddA(req.Questions[0].Name, 60, net.ParseIP(answerIP))
				wire, _ := resp.Pack()
				_, _ = pc.WriteTo(wire, r)
			}(pkt, remote)
		}
	}()
	return pc.LocalAddr().String(), func() {
		_ = pc.Close()
		<-done
	}
}

func startTCPUpstream(t *testing.T, answerIP string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var lenBuf [2]byte
				if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
					return
				}
				pkt := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
				if _, err := io.ReadFull(c, pkt); err != nil {
					return
				}
				req, err := dnsmsg.Parse(pkt)
				if err != nil || len(req.Questions) == 0 {
					return
				}
				resp := dnsmsg.NewResponse(req, dnsmsg.RCodeNoError)
				resp.AddA(req.Questions[0].Name, 60, net.ParseIP(answerIP))
				wire, _ := resp.Pack()
				frame := make([]byte, 2+len(wire))
				binary.BigEndian.PutUint16(frame[0:2], uint16(len(wire)))
				copy(frame[2:], wire)
				_, _ = c.Write(frame)
			}(conn)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		<-done
	}
}

func TestFastestStrategyDoesNotPenalizeCanceledSlowerUpstream(t *testing.T) {
	fastAddr, stopFast := startDelayedUDPUpstream(t, 0, "1.1.1.1")
	defer stopFast()
	slowAddr, stopSlow := startDelayedUDPUpstream(t, 250*time.Millisecond, "8.8.8.8")
	defer stopSlow()

	res := New([]string{"udp://" + slowAddr, "udp://" + fastAddr}, "fastest", 2*time.Second)
	q := dnsmsg.NewQuery(0x1234, "example.com", dnsmsg.TypeA)
	wire, _ := q.Pack()

	respWire, winner, err := res.Exchange(context.Background(), wire)
	if err != nil {
		t.Fatalf("Exchange failed: %v", err)
	}
	if winner != "udp://"+fastAddr {
		t.Fatalf("expected fast upstream %q to win, got %q", "udp://"+fastAddr, winner)
	}
	parsed, err := dnsmsg.Parse(respWire)
	if err != nil || len(parsed.ExtractIPs()) != 1 || parsed.ExtractIPs()[0].String() != "1.1.1.1" {
		t.Fatalf("unexpected fastest response: %+v err=%v", parsed, err)
	}

	// Give losing goroutine a moment to finish cancellation path.
	time.Sleep(40 * time.Millisecond)

	for _, st := range res.Stats() {
		if !st.Healthy || st.Failures > 0 {
			t.Fatalf("expected losing raced upstream to remain healthy without false failures, got %+v", st)
		}
	}
}

func TestTCPAndDoHAndRoundRobinUpstreams(t *testing.T) {
	tcpAddr, stopTCP := startTCPUpstream(t, "198.51.100.1")
	defer stopTCP()

	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		req, err := dnsmsg.Parse(body)
		if err != nil || len(req.Questions) == 0 {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		resp := dnsmsg.NewResponse(req, dnsmsg.RCodeNoError)
		resp.AddA(req.Questions[0].Name, 60, net.ParseIP("198.51.100.2"))
		wire, _ := resp.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	}))
	defer dohSrv.Close()

	res := New([]string{"tcp://" + tcpAddr, dohSrv.URL}, "round-robin", 2*time.Second)
	q := dnsmsg.NewQuery(0x9999, "example.org", dnsmsg.TypeA)
	wire, _ := q.Pack()

	_, addr1, err := res.Exchange(context.Background(), wire)
	if err != nil {
		t.Fatalf("first round-robin exchange failed: %v", err)
	}
	_, addr2, err := res.Exchange(context.Background(), wire)
	if err != nil {
		t.Fatalf("second round-robin exchange failed: %v", err)
	}
	if addr1 == addr2 {
		t.Fatalf("expected round-robin to alternate upstreams, both used %q", addr1)
	}
}

func startTCPUpstreamRCode(t *testing.T, rcode uint16, delay time.Duration, answerIP string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var lenBuf [2]byte
				if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
					return
				}
				pkt := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
				if _, err := io.ReadFull(c, pkt); err != nil {
					return
				}
				if delay > 0 {
					time.Sleep(delay)
				}
				req, err := dnsmsg.Parse(pkt)
				if err != nil || len(req.Questions) == 0 {
					return
				}
				resp := dnsmsg.NewResponse(req, rcode)
				if answerIP != "" {
					resp.AddA(req.Questions[0].Name, 60, net.ParseIP(answerIP))
				}
				wire, _ := resp.Pack()
				frame := make([]byte, 2+len(wire))
				binary.BigEndian.PutUint16(frame[0:2], uint16(len(wire)))
				copy(frame[2:], wire)
				_, _ = c.Write(frame)
			}(conn)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		<-done
	}
}

func TestFastestIgnoresInstantRefused(t *testing.T) {
	refusedAddr, stopRefused := startTCPUpstreamRCode(t, dnsmsg.RCodeRefused, 0, "")
	defer stopRefused()
	goodAddr, stopGood := startTCPUpstreamRCode(t, dnsmsg.RCodeNoError, 150*time.Millisecond, "140.82.112.4")
	defer stopGood()

	res := New([]string{"tcp://" + refusedAddr, "tcp://" + goodAddr}, "fastest", 2*time.Second)
	q := dnsmsg.NewQuery(0x4242, "github.com", dnsmsg.TypeA)
	wire, _ := q.Pack()
	respWire, winner, err := res.Exchange(context.Background(), wire)
	if err != nil {
		t.Fatalf("Exchange failed: %v", err)
	}
	if winner != "tcp://"+goodAddr {
		t.Fatalf("instant REFUSED must not win the race, winner=%q", winner)
	}
	parsed, err := dnsmsg.Parse(respWire)
	if err != nil || len(parsed.ExtractIPs()) != 1 || parsed.ExtractIPs()[0].String() != "140.82.112.4" {
		t.Fatalf("unexpected response: %+v err=%v", parsed, err)
	}
}
