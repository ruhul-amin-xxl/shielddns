package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/ruhul-amin-xxl/shielddns/internal/config"
	"github.com/ruhul-amin-xxl/shielddns/internal/dnsmsg"
	"github.com/ruhul-amin-xxl/shielddns/internal/engine"
	"github.com/ruhul-amin-xxl/shielddns/internal/sysdns"
	"github.com/ruhul-amin-xxl/shielddns/internal/update"
	"github.com/ruhul-amin-xxl/shielddns/internal/web"
)

// Version is set via ldflags at release build time.
var Version = "3.0.0"

// Run executes the ShieldDNS CLI and returns an exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printHelp(stdout)
		return 0
	}

	cmd := args[0]
	rest := args[1:]

	switch cmd {
	case "init":
		return runInit(rest, stdout, stderr)
	case "run", "start", "serve":
		return runServe(rest, false, stdout, stderr)
	case "desktop", "gui", "tray":
		return runServe(rest, true, stdout, stderr)
	case "test", "trace":
		return runTest(rest, stdout, stderr)
	case "check", "validate":
		return runCheck(rest, stdout, stderr)
	case "bench":
		return runBench(rest, stdout, stderr)
	case "update", "upgrade":
		return runUpdate(stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "shielddns %s\n", Version)
		return 0
	case "help", "--help", "-h":
		printHelp(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "shielddns: unknown command %q\n\n", cmd)
		printHelp(stderr)
		return 2
	}
}

func runInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	force := fs.Bool("force", false, "Overwrite existing shielddns.json")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	targetDir := "."
	if fs.NArg() > 0 {
		targetDir = fs.Arg(0)
	}
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		fmt.Fprintf(stderr, "init failed: %v\n", err)
		return 1
	}

	cfgPath := filepath.Join(targetDir, config.DefaultConfigFile)
	if !*force {
		if _, err := os.Stat(cfgPath); err == nil {
			fmt.Fprintf(stderr, "init failed: %s already exists (use --force to overwrite)\n", cfgPath)
			return 1
		}
	}

	listPath := filepath.Join(targetDir, "custom-blocklist.txt")
	if _, err := os.Stat(listPath); os.IsNotExist(err) || *force {
		starter := `# Custom ShieldDNS Blocklist (supports Adblock, Hosts, Wildcard, and Domain syntax)
||ads.example.com^
||telemetry.example.net^
# Allowlist example:
# @@||important.example.com^
`
		if err := os.WriteFile(listPath, []byte(starter), 0o644); err != nil {
			fmt.Fprintf(stderr, "init failed: %v\n", err)
			return 1
		}
	}

	cfg := config.Default()
	cfg.ConfigPath = cfgPath
	cfg.Blocklists = append(cfg.Blocklists,
		config.BlocklistSource{
			ID:          "bl-local",
			Name:        "Local Custom List",
			Category:    "Custom",
			Description: "Local custom filter rules in custom-blocklist.txt.",
			File:        "custom-blocklist.txt",
			Enabled:     true,
		})
	if err := cfg.Save(); err != nil {
		fmt.Fprintf(stderr, "init failed: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "Initialized ShieldDNS configuration in %s\n", cfgPath)
	fmt.Fprintf(stdout, "Next steps:\n")
	if targetDir != "." {
		fmt.Fprintf(stdout, "  cd %s\n", targetDir)
	}
	fmt.Fprintf(stdout, "  shielddns check\n")
	fmt.Fprintf(stdout, "  shielddns run\n")
	return 0
}

func runServe(args []string, openUIByDefault bool, stdout, stderr io.Writer) int {
	go update.Check(Version, stdout)
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "Path to shielddns.json")
	dnsAddr := fs.String("dns", "", "Override DNS listen address (e.g. 127.0.0.1:53 or 0.0.0.0:53)")
	httpAddr := fs.String("http", "", "Override HTTP dashboard & DoH address (e.g. 127.0.0.1:3080)")
	noTCP := fs.Bool("no-tcp", false, "Disable TCP DNS listener")
	noDoH := fs.Bool("no-doh", false, "Disable DNS-over-HTTPS endpoint")
	setSysDNS := fs.Bool("set-system-dns", false, "Set active Windows network adapter DNS to ShieldDNS (requires Administrator & port 53; restores on exit)")
	openBrowser := fs.Bool("open-browser", openUIByDefault, "Open the ShieldDNS web dashboard automatically in the default browser")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(stderr, "getwd error: %v\n", err)
		return 1
	}

	if openUIByDefault && *cfgPath == "" {
		defaultCfg := filepath.Join(cwd, config.DefaultConfigFile)
		if _, statErr := os.Stat(defaultCfg); os.IsNotExist(statErr) {
			_ = runInit(nil, stdout, stderr)
		}
	}

	cfg, err := config.Load(cwd, *cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	if *dnsAddr != "" {
		cfg.DNSListen = *dnsAddr
	}
	if *httpAddr != "" {
		cfg.HTTPListen = *httpAddr
	}
	if *noTCP {
		cfg.EnableTCP = false
	}
	if *noDoH {
		cfg.EnableDoH = false
	}

	eng, err := engine.New(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "engine init error: %v\n", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if hasRemoteBlocklists(cfg) {
		fmt.Fprintf(stdout, "Syncing remote blocklists...\n")
		syncCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
		if err := eng.ReloadBlocklists(syncCtx, true); err != nil && ctx.Err() == nil {
			fmt.Fprintf(stderr, "blocklist sync warning: %v\n", err)
		}
		cancel()
		st := eng.Filter().Stats()
		fmt.Fprintf(stdout, "Blocklists ready: %d block rules from %d list(s)\n", st.BlockRules, st.LoadedLists)
	}

	sysMgr := sysdns.NewManager(cfg.DNSListen)
	defer func() {
		if st, rerr := sysMgr.Restore(); rerr != nil {
			fmt.Fprintf(stderr, "warning: failed to restore Windows adapter DNS: %v\n", rerr)
		} else if st.AdapterName != "" {
			fmt.Fprintf(stdout, "Restored Windows network adapter DNS (%s).\n", st.AdapterName)
		}
	}()

	dnsReady := make(chan string, 1)
	httpReady := make(chan string, 1)
	errCh := make(chan error, 2)
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := eng.ServeDNS(ctx, cfg.DNSListen, cfg.EnableTCP, dnsReady); err != nil {
			errCh <- err
		}
	}()

	webSrv := web.NewServer(eng, true).WithSysDNS(sysMgr)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := webSrv.Serve(ctx, cfg.HTTPListen, httpReady); err != nil {
			errCh <- err
		}
	}()

	var boundDNS, boundHTTP string
	for boundDNS == "" || boundHTTP == "" {
		select {
		case err := <-errCh:
			stop()
			wg.Wait()
			fmt.Fprintf(stderr, "startup error: %v\n", err)
			return 1
		case a := <-dnsReady:
			boundDNS = a
			sysMgr.UpdateListenAddr(boundDNS)
		case a := <-httpReady:
			boundHTTP = a
		}
	}

	if *setSysDNS {
		st, serr := sysMgr.Apply()
		if serr != nil {
			fmt.Fprintf(stderr, "system DNS warning: %v\n", serr)
		} else {
			fmt.Fprintf(stdout, "  System DNS:   %s -> %s (auto-restores on exit)\n", st.AdapterName, st.AppliedDNS)
		}
	}

	dashURL := fmt.Sprintf("http://%s/", dashboardBrowserHost(boundHTTP))
	fStats := eng.Filter().Stats()
	fmt.Fprintf(stdout, "ShieldDNS %s running!\n", Version)
	fmt.Fprintf(stdout, "  DNS (UDP%s): %s\n", tcpLabel(cfg.EnableTCP), boundDNS)
	fmt.Fprintf(stdout, "  Dashboard:    %s\n", dashURL)
	if cfg.EnableDoH {
		fmt.Fprintf(stdout, "  DoH Endpoint: %sdns-query\n", dashURL)
	}
	fmt.Fprintf(stdout, "  Prometheus:   %smetrics\n", dashURL)
	fmt.Fprintf(stdout, "  Rules Loaded: %d block, %d allow, %d rewrite\n", fStats.BlockRules, fStats.AllowRules, fStats.RewriteRules)
	if isLoopbackListen(boundDNS) {
		fmt.Fprintf(stdout, "  Note: DNS is bound to localhost. For Windows system-wide blocking run as Admin:\n")
		fmt.Fprintf(stdout, "        shielddns desktop --dns 127.0.0.1:53 --set-system-dns\n")
	}
	fmt.Fprintf(stdout, "Press Ctrl+C to stop (restores system DNS if enabled).\n")

	if *openBrowser {
		launchBrowser(dashURL)
	}

	go func() {
		updateEvery := time.Duration(cfg.BlocklistUpdateHours) * time.Hour
		if updateEvery <= 0 {
			updateEvery = 12 * time.Hour
		}
		updateTicker := time.NewTicker(updateEvery)
		defer updateTicker.Stop()
		statsTicker := time.NewTicker(time.Hour)
		defer statsTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-updateTicker.C:
				if !hasRemoteBlocklists(cfg) {
					continue
				}
				syncCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
				err := eng.ReloadBlocklists(syncCtx, true)
				cancel()
				st := eng.Filter().Stats()
				if err != nil && ctx.Err() == nil {
					fmt.Fprintf(stderr, "[%s] blocklist auto-update warning: %v (rules live: %d)\n",
						time.Now().Format("2006-01-02 15:04:05"), err, st.BlockRules)
				} else {
					fmt.Fprintf(stdout, "[%s] blocklists auto-updated: %d block rules from %d list(s)\n",
						time.Now().Format("2006-01-02 15:04:05"), st.BlockRules, st.LoadedLists)
				}
			case <-statsTicker.C:
				sum := eng.Analytics().Summary()
				st := eng.Filter().Stats()
				fmt.Fprintf(stdout, "[%s] stats: %d queries, %d blocked (%.1f%%), %d block rules loaded\n",
					time.Now().Format("2006-01-02 15:04:05"),
					sum.TotalQueries, sum.BlockedQueries, sum.BlockPercent, st.BlockRules)
			}
		}
	}()

	select {
	case <-ctx.Done():
	case err := <-errCh:
		fmt.Fprintf(stderr, "server error: %v\n", err)
		stop()
		wg.Wait()
		return 1
	}

	wg.Wait()
	fmt.Fprintf(stdout, "ShieldDNS stopped cleanly.\n")
	return 0
}

func dashboardBrowserHost(bound string) string {
	host, port, err := net.SplitHostPort(bound)
	if err != nil {
		return bound
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		return net.JoinHostPort("127.0.0.1", port)
	}
	return bound
}

func launchBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}

func runTest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "Path to shielddns.json")
	clientIP := fs.String("client", "127.0.0.1", "Simulated client IP")
	qtype := fs.String("type", "A", "DNS record type")
	asJSON := fs.Bool("json", false, "Output trace as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintf(stderr, "usage: shielddns test [flags] <domain>\n")
		return 2
	}

	cwd, _ := os.Getwd()
	cfg, err := config.Load(cwd, *cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}
	eng, err := engine.New(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "engine error: %v\n", err)
		return 1
	}

	trace := eng.TestDomain(fs.Arg(0), *qtype, *clientIP)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(trace)
		return 0
	}

	fmt.Fprintf(stdout, "Domain:   %s (%s)\n", trace.Domain, trace.QType)
	fmt.Fprintf(stdout, "Client:   %s", trace.ClientIP)
	if trace.ClientProfile != "" {
		fmt.Fprintf(stdout, " (profile: %s)", trace.ClientProfile)
	}
	fmt.Fprintln(stdout)
	fmt.Fprintf(stdout, "Status:   %s\n", trace.FinalStatus)
	if trace.Decision.Reason != "" {
		fmt.Fprintf(stdout, "Reason:   %s\n", trace.Decision.Reason)
	}
	if trace.Decision.Rule != "" {
		fmt.Fprintf(stdout, "Rule:     %s (source: %s)\n", trace.Decision.Rule, trace.Decision.Source)
	}
	if trace.Threat.Suspicious {
		fmt.Fprintf(stdout, "Threat:   %s (score=%d, entropy=%.2f) — %s\n",
			trace.Threat.Category, trace.Threat.Score, trace.Threat.Entropy, trace.Threat.Reason)
	} else {
		fmt.Fprintf(stdout, "Entropy:  %.2f (clean)\n", trace.Threat.Entropy)
	}
	return 0
}

func runCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "Path to shielddns.json")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cwd, _ := os.Getwd()
	cfg, err := config.Load(cwd, *cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "config invalid: %v\n", err)
		return 1
	}
	eng, err := engine.New(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "filter load failed: %v\n", err)
		return 1
	}
	st := eng.Filter().Stats()
	remoteFeeds := 0
	for _, src := range cfg.Blocklists {
		if src.Enabled && src.URL != "" {
			remoteFeeds++
		}
	}
	fmt.Fprintf(stdout, "Configuration OK (%s)\n", cfg.ConfigPath)
	fmt.Fprintf(stdout, "Loaded %d blocklist(s): %d block rules, %d allow rules, %d rewrites, %d upstreams\n",
		st.LoadedLists, st.BlockRules, st.AllowRules, st.RewriteRules, len(cfg.Upstreams))
	fmt.Fprintf(stdout, "Remote feeds configured: %d (downloaded on `shielddns run`, auto-updated every %dh)\n",
		remoteFeeds, cfg.BlocklistUpdateHours)
	return 0
}

func runBench(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	fs.SetOutput(stderr)
	iters := fs.Int("iterations", 100000, "Number of lookups to benchmark")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *iters <= 0 {
		*iters = 100000
	}

	cfg := config.Default()
	eng, err := engine.New(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "bench error: %v\n", err)
		return 1
	}

	domains := []string{"ads.doubleclick.net", "github.com", "metrics.tiktok.com", "shield.local", "google-analytics.com"}
	fStart := time.Now()
	for i := 0; i < *iters; i++ {
		_ = eng.Filter().Evaluate(domains[i%len(domains)], "127.0.0.1")
	}
	fDur := time.Since(fStart)
	fOps := float64(*iters) / fDur.Seconds()

	q := dnsmsg.NewQuery(42, "example.com", dnsmsg.TypeA)
	resp := dnsmsg.NewResponse(q, dnsmsg.RCodeNoError)
	resp.AddA("example.com", 300, net.ParseIP("93.184.216.34"))
	wire, _ := resp.Pack()
	eng.Cache().Put("example.com", dnsmsg.TypeA, dnsmsg.RCodeNoError, 300, wire)

	cStart := time.Now()
	for i := 0; i < *iters; i++ {
		_, _, _ = eng.Cache().Get("example.com", dnsmsg.TypeA, uint16(i))
	}
	cDur := time.Since(cStart)
	cOps := float64(*iters) / cDur.Seconds()

	fmt.Fprintf(stdout, "ShieldDNS Micro-Benchmark (%d iterations)\n", *iters)
	fmt.Fprintf(stdout, "  Filter Lookups: %.0f ops/sec (%s total)\n", fOps, fDur.Round(time.Microsecond))
	fmt.Fprintf(stdout, "  Cache Lookups:  %.0f ops/sec (%s total)\n", cOps, cDur.Round(time.Microsecond))
	return 0
}

func hasRemoteBlocklists(cfg *config.Config) bool {
	for _, src := range cfg.Blocklists {
		if src.Enabled && src.URL != "" {
			return true
		}
	}
	return false
}

func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func tcpLabel(enabled bool) string {
	if enabled {
		return "+TCP"
	}
	return ""
}

func printHelp(w io.Writer) {
	fmt.Fprintf(w, `ShieldDNS — Ultimate single-binary DNS Ad Blocker, Privacy Shield & Threat Firewall

Usage:
  shielddns <command> [flags]

Commands:
  init [dir]          Create starter shielddns.json and custom-blocklist.txt
  run                 Start UDP/TCP DNS server, DoH server, Web Dashboard & /metrics
  desktop             Auto-init, start DNS/HTTP server, and launch Web Dashboard UI
  test <domain>       Trace filter rules, rewrites, services & DGA/tunneling score
  check               Validate configuration and blocklists
  bench               Run local filter & cache throughput benchmark
  update              Check for a newer ShieldDNS release
  version             Print ShieldDNS version
  help                Show this help message

Examples:
  shielddns init
  shielddns run --dns 127.0.0.1:5353 --http 127.0.0.1:3080
  shielddns desktop --dns 127.0.0.1:53 --set-system-dns
  shielddns test ads.doubleclick.net
  shielddns bench --iterations 200000
`)
}

func runUpdate(stdout, stderr io.Writer) int {
	fmt.Fprintf(stdout, "ShieldDNS %s — checking for updates...\n", Version)
	info, err := update.Latest()
	if err != nil {
		fmt.Fprintf(stderr, "update check failed: %v\n", err)
		return 1
	}
	if update.IsNewer(info.Tag, Version) {
		fmt.Fprintf(stdout, "New version %s available!\nDownload: %s\n", info.Tag, info.HTMLURL)
		fmt.Fprintf(stdout, "Windows: shielddns-%s-windows-amd64.exe\nLinux: shielddns-%s-linux-amd64\nAndroid: shielddns-android.apk\n", info.Tag, info.Tag)
	} else {
		fmt.Fprintf(stdout, "You are on the latest version (%s). Rules auto-update every 12h.\n", info.Tag)
	}
	return 0
}
