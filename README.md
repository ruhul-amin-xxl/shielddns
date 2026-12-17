# ShieldDNS

[![CI](https://github.com/ruhul-amin-xxl/shielddns/actions/workflows/ci.yml/badge.svg)](https://github.com/ruhul-amin-xxl/shielddns/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.22+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)](#architecture)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**The ultimate single-binary, zero-dependency network-wide DNS Ad Blocker, Privacy Shield & Real-Time Threat Firewall written in pure Go.**

Inspired by AdGuard Home — engineered with **zero external dependencies**, built-in **CNAME Cloaking Uncloaker**, **DNS Rebinding Attack Guard**, **Heuristic DGA & DNS-Tunneling Detector**, **Optimistic Serve-Stale Caching**, **RFC-8484 DoH + DoT**, **Native Prometheus `/metrics`**, and an embedded dark-mode **Real-Time Web Dashboard**.

---


## Download (Windows / Linux / macOS / Android)

Grab the latest from [Releases](https://github.com/ruhul-amin-xxl/shielddns/releases):
`shielddns-vX.Y.Z-windows-amd64.exe`, `shielddns-vX.Y.Z-linux-amd64`,
`shielddns-vX.Y.Z-darwin-arm64`, or **`shielddns-android.apk`** for your phone.

One-line install (Linux/macOS): `curl -fsSL https://raw.githubusercontent.com/ruhul-amin-xxl/shielddns/main/scripts/install.sh | sh`

Windows: download the `.exe`, double-click `run-shielddns.bat`, done.

Android: install the APK, tap **START PROTECTION**, allow the VPN prompt.
It points your phone at ad-blocking DNS (AdGuard by default, or your own
ShieldDNS PC IP) — no root, no traffic tunnel, near-zero battery use.

## Auto-updates

- **Rules:** blocklists (StevenBlack + AdGuard + oisd, 424k+ rules) refresh
  automatically every 12 hours, on desktop and Android.
- **App:** ShieldDNS checks GitHub Releases on start and tells you when a
  new version is out. Run `shielddns update` anytime (Android checks on launch).


## ShieldDNS vs. AdGuard Home

| Feature | ShieldDNS | AdGuard Home |
| :--- | :---: | :---: |
| **External Dependencies** | **Zero (Pure Go stdlib)** | 100+ Go & JS build deps |
| **UDP / TCP / DoH Server + DoH/DoT Upstreams** | Built-in | Built-in |
| **Adblock (`||`, `@@`, `$important`), Hosts & Wildcard Lists** | Built-in (`O(labels)` lookup) | Built-in |
| **CNAME Cloaking Uncloaker** | **Built-in** | Partial / limited |
| **DNS Rebinding Attack Guard** | **Built-in (with exempt list)** | Not built-in |
| **DGA & DNS-Tunneling Entropy Detector** | **Built-in (`off` / `alert` / `block`)** | Not built-in |
| **Optimistic Serve-Stale DNS Cache** | **Built-in (async refresh)** | Optimistic cache |
| **Per-Client CIDR Profiles + Bedtime/Focus Schedules** | **Built-in** | Manual / limited |
| **One-Click Service Blocker & SafeSearch** | **Built-in (12 categories)** | Built-in |
| **Wildcard Local DNS Rewrites (`*.home.lab`)** | **Built-in** | Built-in |
| **Native Prometheus `/metrics` & Webhook Threat Alerts** | **Built-in** | Requires external exporter |
| **Offline CLI Rule & Threat Tracer (`shielddns test`)** | **Built-in** | No |
| **Built-In Micro-Benchmark (`shielddns bench`)** | **Built-in** | No |

---

## Core Capabilities

### Security & Threat Firewall
- **CNAME Cloaking Uncloaker** — Inspects upstream `CNAME` chains so disguised first-party trackers (e.g. `metrics.shop.com → tracker.doubleclick.net`) are detected and neutralized automatically.
- **DNS Rebinding Guard** — Refuses upstream responses where a public domain resolves to loopback, RFC-1918 private, CGNAT, or link-local IP addresses (with configurable exemptions like `*.home.lab` and `plex.direct`).
- **Heuristic DNS Tunneling & DGA Detector** — Zero-dependency Shannon-entropy, label-length, subdomain-depth, and consonant/digit ratio analyzer that flags or blocks data exfiltration tunnels and malware DGA domains in microseconds.
- **Per-Client Token-Bucket Rate Limiter** — Throttles DNS floods from compromised IoT devices before they saturate your network.
- **Webhook Threat Alerts** — Optional real-time JSON webhook notifications whenever a threat is intercepted.

### Privacy & Parental Controls
- **Multi-Format Blocklist Engine** — Supports Adblock (`||domain^`, `@@||allow^`, `$important`), Hosts (`0.0.0.0 domain`), wildcards (`*.domain`), local files, and remote HTTP(S) feeds — plus a bundled starter ad/tracker/telemetry shield that works offline immediately.
- **One-Click Service Blocker** — Toggle TikTok, Facebook/Meta, Instagram, YouTube, X/Twitter, Reddit, Twitch, Netflix, Discord, Gaming, Gambling, and OS/Smart-TV Telemetry live in the UI.
- **Per-Client Profiles & Overnight Schedules** — Apply SafeSearch, custom rate limits, bypass mode, or daily schedules (e.g. `22:00–07:00` bedtime blocking) per IP or CIDR subnet.
- **Wildcard Local DNS Rewrites** — Instant homelab split-horizon DNS (`*.home.lab → 192.168.1.10`) supporting `A`, `AAAA`, `CNAME`, and `TXT`.

### Performance & Observability
- **Multi-Protocol Smart Upstreams** — Forward over **DoH** (`https://`), **DoT** (`tls://`), **TCP**, or **UDP** with `fastest` parallel racing, `failover`, or `round-robin` routing and per-upstream EMA latency tracking.
- **LRU Cache + Optimistic Serve-Stale** — Sub-millisecond cache hits with background async stale refresh.
- **Embedded Real-Time Dashboard + REST API** — Live SVG traffic chart, filterable query log with one-click Block/Allow, live rule/service/rewrite editors, security shield toggles, and an interactive Rule & Threat Tester.
- **Native Prometheus `/metrics`** — Ready for Grafana out of the box.

---

## Quick Start

### Install

```bash
go install github.com/ruhul-amin-xxl/shielddns/cmd/shielddns@latest
```

Or build from source:

```bash
git clone https://github.com/ruhul-amin-xxl/shielddns.git
cd shielddns
go build -ldflags "-s -w" -o shielddns ./cmd/shielddns
```

### Run Locally (Non-Root Dev Mode)

```bash
# 1. Create starter shielddns.json and custom-blocklist.txt
shielddns init

# 2. Validate configuration and loaded rules
shielddns check

# 3. Start DNS (127.0.0.1:5353 UDP+TCP), DoH, Dashboard & /metrics (127.0.0.1:3080)
shielddns run
```

Open **`http://127.0.0.1:3080/`** for the real-time dashboard!

Out of the box ShieldDNS downloads three large maintained blocklists
(StevenBlack Hosts, AdGuard DNS Filter, oisd Big — 300,000+ rules combined)
on startup and re-downloads them every 12 hours
(`"blocklistUpdateHours": 12`). If a feed fails to download, the others
still load and a warning is logged. The DoH canary
(`use-application-dns.net`) is answered with NXDOMAIN
(`"blockDohCanary": true`) so browsers disable their built-in
DNS-over-HTTPS instead of bypassing ShieldDNS. Note: DNS blocking cannot
remove ads served from the same domain as the content itself (for example
in-app YouTube/Facebook ads) — no DNS blocker can.

### Network-Wide Ad Blocking (LAN Mode)

The default `127.0.0.1:5353` listen address only serves the machine
ShieldDNS runs on — phones and other devices get no protection until you
switch to LAN mode:

```bash
# 1. Listen on all interfaces, standard DNS port (may need sudo/root
#    on Linux for port 53; or keep 5353 and point clients at it manually)
shielddns run --dns 0.0.0.0:53 --http 0.0.0.0:3080
```

2. Give the ShieldDNS machine a fixed LAN IP (DHCP reservation in your
   router, e.g. `192.168.0.10`).
3. In your router's **DHCP settings**, set the DNS server handed to
   clients to that IP (primary: `192.168.0.10`, secondary: leave empty or
   the same IP — a public secondary like `8.8.8.8` lets clients bypass
   ad blocking).
4. Reconnect clients to Wi-Fi so they pick up the new DNS server, then
   verify on a phone/PC: `dig @192.168.0.10 doubleclick.net` should
   return `0.0.0.0`, while `dig @192.168.0.10 github.com` resolves
   normally.
5. Turn off "Private DNS" (Android) / browser "Secure DNS" (DoH) on
   clients, or they will bypass ShieldDNS entirely.

A ready-to-edit example is in
[`shielddns.lan.example.json`](shielddns.lan.example.json) — copy it to
`shielddns.json` and adjust the listen addresses.

### Test DNS Queries

```bash
# Offline diagnostic trace (policy + rewrite + entropy/DGA analysis)
shielddns test ads.doubleclick.net
shielddns test a9f8e7d6c5b4a3928172635443322110ffeeddccbb.exfil.evil.com

# Live UDP query
dig @127.0.0.1 -p 5353 ads.doubleclick.net

# Live JSON DoH query
curl "http://127.0.0.1:3080/resolve?name=shield.local&type=A"

# Prometheus metrics
curl http://127.0.0.1:3080/metrics
```

### Docker

```bash
docker compose up -d
```

---

## CLI Reference

| Command | Description |
| :--- | :--- |
| `shielddns init [dir]` | Scaffold `shielddns.json` and starter `custom-blocklist.txt` |
| `shielddns run` | Run UDP/TCP DNS server, RFC-8484 DoH server, Web Dashboard, and `/metrics` |
| `shielddns test <domain>` | Dry-run trace of filter rules, services, rewrites, and DGA/tunneling score |
| `shielddns check` | Validate `shielddns.json` and all configured blocklist files |
| `shielddns bench` | Run local filter & cache throughput micro-benchmark |
| `shielddns version` | Display ShieldDNS version |

---

## Architecture

```text
shielddns/
├── cmd/shielddns/         # CLI binary entrypoint
├── internal/
│   ├── dnsmsg/            # Zero-dep RFC-1035 / EDNS0 wire codec (loop-safe compression)
│   ├── cache/             # Thread-safe LRU cache with Optimistic Serve-Stale
│   ├── filter/            # O(labels) Adblock/Hosts/Wildcard engine, services, schedules, rewrites
│   ├── security/          # CNAME uncloaking, DNS rebinding guard, DGA/tunneling detector, rate limiter
│   ├── upstream/          # DoH, DoT, TCP & UDP resolver with fastest/failover/round-robin routing
│   ├── analytics/         # Ring-buffer query log, threat feed, timeline, Prometheus exporter
│   ├── engine/            # Core DNS pipeline + UDP/TCP server
│   ├── web/               # Embedded Dashboard UI, REST API, RFC-8484 DoH & JSON /resolve
│   ├── config/            # Atomic JSON config loader & validator
│   └── cli/               # CLI commands & micro-benchmark runner
├── Dockerfile             # Minimal multi-stage scratch container image
└── .github/workflows/     # CI race-detector tests & cross-platform releases (incl. ARM64/RPi)
```

---

## Development & Testing

```bash
go vet ./...
go test -v -race ./...
go run ./cmd/shielddns bench
```

## Contributing & Security

- Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).
- To report a security issue, see [SECURITY.md](SECURITY.md).

## License

MIT © [ruhul-amin-xxl](https://github.com/ruhul-amin-xxl) — see [LICENSE](LICENSE).
