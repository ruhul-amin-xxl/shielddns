package web

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ruhul-amin-xxl/shielddns/internal/config"
	"github.com/ruhul-amin-xxl/shielddns/internal/dnsmsg"
	"github.com/ruhul-amin-xxl/shielddns/internal/engine"
)

func TestWebDashboardDoHMetricsAndAuth(t *testing.T) {
	cfg := config.Default()
	cfg.AdminToken = "secret-token-123"
	cfg.Rewrites = []config.RewriteRule{
		{Domain: "nas.local", Type: "A", Answer: "192.168.1.50", TTL: 300},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	eng, err := engine.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(NewServer(eng, false).Handler())
	defer ts.Close()

	// 1. UI HTML loads cleanly
	resp, err := http.Get(ts.URL + "/")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / failed: err=%v status=%v", err, resp)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), "ShieldDNS") {
		t.Fatalf("UI missing ShieldDNS title")
	}

	// 2. RFC-8484 DoH POST & GET work for local rewrite and blocked domain
	q := dnsmsg.NewQuery(0x1111, "nas.local", dnsmsg.TypeA)
	wire, _ := q.Pack()

	dohPost, err := http.Post(ts.URL+"/dns-query", "application/dns-message", bytes.NewReader(wire))
	if err != nil || dohPost.StatusCode != http.StatusOK {
		t.Fatalf("DoH POST failed: %v", err)
	}
	postRespBytes, _ := io.ReadAll(dohPost.Body)
	_ = dohPost.Body.Close()
	parsedPost, err := dnsmsg.Parse(postRespBytes)
	if err != nil || len(parsedPost.ExtractIPs()) != 1 || parsedPost.ExtractIPs()[0].String() != "192.168.1.50" {
		t.Fatalf("unexpected DoH POST answer: %+v err=%v", parsedPost, err)
	}

	qBlock := dnsmsg.NewQuery(0x2222, "ads.doubleclick.net", dnsmsg.TypeA)
	wireBlock, _ := qBlock.Pack()
	b64Padded := base64.URLEncoding.EncodeToString(wireBlock)
	dohGet, err := http.Get(ts.URL + "/dns-query?dns=" + b64Padded)
	if err != nil || dohGet.StatusCode != http.StatusOK {
		t.Fatalf("DoH GET failed: %v", err)
	}
	getRespBytes, _ := io.ReadAll(dohGet.Body)
	_ = dohGet.Body.Close()
	parsedGet, err := dnsmsg.Parse(getRespBytes)
	if err != nil || len(parsedGet.ExtractIPs()) != 1 || parsedGet.ExtractIPs()[0].String() != "0.0.0.0" {
		t.Fatalf("unexpected DoH GET block answer: %+v", parsedGet)
	}

	// 3. JSON /resolve endpoint
	resJSON, err := http.Get(ts.URL + "/resolve?name=nas.local&type=A")
	if err != nil || resJSON.StatusCode != http.StatusOK {
		t.Fatalf("/resolve failed: %v", err)
	}
	var resolved map[string]any
	_ = json.NewDecoder(resJSON.Body).Decode(&resolved)
	_ = resJSON.Body.Close()
	if resolved["Action"] != "rewritten" {
		t.Fatalf("expected rewritten action from /resolve, got %+v", resolved)
	}

	// 4. Admin API rejects unauthenticated requests when AdminToken is set
	unauth, err := http.Get(ts.URL + "/api/overview")
	if err != nil || unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %v", unauth)
	}
	_ = unauth.Body.Close()

	// 5. Authenticated API mutation: add custom rule, toggle service, test trace
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/rules", strings.NewReader(`{"rule":"||custom-tracker.test^"}`))
	req.Header.Set("Authorization", "Bearer secret-token-123")
	req.Header.Set("Content-Type", "application/json")
	ruleResp, err := http.DefaultClient.Do(req)
	if err != nil || ruleResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/rules failed: err=%v status=%v", err, ruleResp)
	}
	_ = ruleResp.Body.Close()

	testReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/test?domain=custom-tracker.test", nil)
	testReq.Header.Set("Authorization", "Bearer secret-token-123")
	testResp, err := http.DefaultClient.Do(testReq)
	if err != nil || testResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/test failed: %v", err)
	}
	var trace map[string]any
	_ = json.NewDecoder(testResp.Body).Decode(&trace)
	_ = testResp.Body.Close()
	if trace["finalStatus"] != "blocked" {
		t.Fatalf("expected custom rule to block in /api/test, got %+v", trace)
	}

	// 6. Prometheus /metrics endpoint
	metResp, err := http.Get(ts.URL + "/metrics")
	if err != nil || metResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /metrics failed: %v", err)
	}
	metBody, _ := io.ReadAll(metResp.Body)
	_ = metResp.Body.Close()
	if !strings.Contains(string(metBody), "shielddns_queries_total") || !strings.Contains(string(metBody), "shielddns_queries_blocked_total") {
		t.Fatalf("Prometheus metrics missing expected counters: %s", string(metBody))
	}
}

func TestClientIPFromHTTPTrustsXFFOnlyFromLoopback(t *testing.T) {
	reqRemote := httptest.NewRequest(http.MethodGet, "/dns-query", nil)
	reqRemote.RemoteAddr = "203.0.113.5:54321"
	reqRemote.Header.Set("X-Forwarded-For", "192.168.1.99")
	if got := clientIPFromHTTP(reqRemote); got != "203.0.113.5" {
		t.Fatalf("expected untrusted X-Forwarded-For to be ignored, got %q", got)
	}

	reqLocal := httptest.NewRequest(http.MethodGet, "/dns-query", nil)
	reqLocal.RemoteAddr = "127.0.0.1:54321"
	reqLocal.Header.Set("X-Forwarded-For", "192.168.1.99, 127.0.0.1")
	if got := clientIPFromHTTP(reqLocal); got != "192.168.1.99" {
		t.Fatalf("expected loopback X-Forwarded-For to be honored, got %q", got)
	}
}

func TestExtendedUnifiedDashboardAPIs(t *testing.T) {
	cfg := config.Default()
	eng, err := engine.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(NewServer(eng, false).Handler())
	defer ts.Close()

	// 1. Overview returns 38 services and 10 blocklists
	ovResp, err := http.Get(ts.URL + "/api/overview")
	if err != nil || ovResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/overview failed: %v", err)
	}
	var ov map[string]any
	_ = json.NewDecoder(ovResp.Body).Decode(&ov)
	_ = ovResp.Body.Close()

	catalog, _ := ov["serviceCatalog"].([]any)
	if len(catalog) != 38 {
		t.Fatalf("expected exactly 38 services in serviceCatalog, got %d", len(catalog))
	}
	lists, _ := ov["blocklists"].([]any)
	if len(lists) != 10 {
		t.Fatalf("expected 10 curated default blocklists, got %d", len(lists))
	}

	// 2. Bulk service toggle (/api/services)
	svcResp, err := http.Post(ts.URL+"/api/services", "application/json", strings.NewReader(`{"ids":["tiktok","temu"],"blocked":true}`))
	if err != nil || svcResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/services bulk failed: %v", err)
	}
	_ = svcResp.Body.Close()
	if tr := eng.TestDomain("api.temu.com", "A", "127.0.0.1"); tr.FinalStatus != "blocked" {
		t.Fatalf("expected temu blocked after /api/services, got %+v", tr)
	}

	// 3. Blocklists toggle & custom subscription (/api/blocklists)
	blResp, err := http.Post(ts.URL+"/api/blocklists", "application/json", strings.NewReader(`{"id":"bl-adult","enabled":true}`))
	if err != nil || blResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/blocklists toggle failed: %v", err)
	}
	_ = blResp.Body.Close()
	if tr := eng.TestDomain("pornhub.com", "A", "127.0.0.1"); tr.FinalStatus != "blocked" {
		t.Fatalf("expected bl-adult seed domain blocked after enabling list, got %+v", tr)
	}

	// 4. Devices registration & strictness profile (/api/devices)
	devResp, err := http.Post(ts.URL+"/api/devices", "application/json", strings.NewReader(`{"name":"Study Tablet","ip":"192.168.1.222","mac":"AA:BB:CC:00:11:22","type":"tablet","profile":"Kids"}`))
	if err != nil || devResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/devices failed: %v", err)
	}
	_ = devResp.Body.Close()
	if tr := eng.TestDomain("www.google.com", "A", "192.168.1.222"); tr.FinalStatus != "rewritten" {
		t.Fatalf("expected Kids profile device to enforce SafeSearch, got %+v", tr)
	}

	// 5. Per-app bypass (/api/apps)
	appResp, err := http.Post(ts.URL+"/api/apps", "application/json", strings.NewReader(`{"name":"Corp Portal","pkg":"corp.portal.app","category":"Work & VPN","domains":["doubleclick.net"]}`))
	if err != nil || appResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/apps failed: %v", err)
	}
	_ = appResp.Body.Close()
	if tr := eng.TestDomain("ads.doubleclick.net", "A", "127.0.0.1"); tr.FinalStatus != "allowed" {
		t.Fatalf("expected bypassed app domain to skip blocklist, got %+v", tr)
	}

	// 6. Settings: granular SafeSearch & IPv6 disable (/api/settings)
	setResp, err := http.Post(ts.URL+"/api/settings", "application/json", strings.NewReader(`{"safeSearchMaster":true,"google":true,"youtube":true,"youtubeLevel":"Moderate","ipv6Enabled":false}`))
	if err != nil || setResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/settings failed: %v", err)
	}
	_ = setResp.Body.Close()
	if tr := eng.TestDomain("www.youtube.com", "A", "127.0.0.1"); tr.Decision.Rewrite == nil || tr.Decision.Rewrite.Answer != "restrictmoderate.youtube.com" {
		t.Fatalf("expected Moderate YouTube SafeSearch target, got %+v", tr)
	}

	q6 := dnsmsg.NewQuery(0x99, "example.com", dnsmsg.TypeAAAA)
	w6, _ := q6.Pack()
	_, ev6 := eng.HandleDNSWire(context.Background(), w6, "127.0.0.1", "udp")
	if ev6.Reason != "ipv6-disabled" {
		t.Fatalf("expected ipv6-disabled NODATA response, got %+v", ev6)
	}

	// 7. System DNS status endpoint (/api/system/dns)
	sysResp, err := http.Get(ts.URL + "/api/system/dns")
	if err != nil || sysResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/system/dns failed: %v", err)
	}
	_ = sysResp.Body.Close()
}
