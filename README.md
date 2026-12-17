<div align="center">

# 🛡️ ShieldDNS

**Network-wide ad, tracker and threat blocking at the DNS level — one small binary, zero dependencies.**

[![Latest Release](https://img.shields.io/github/v/release/ruhul-amin-xxl/shielddns?label=release&color=brightgreen)](https://github.com/ruhul-amin-xxl/shielddns/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/ruhul-amin-xxl/shielddns/total?color=blue)](https://github.com/ruhul-amin-xxl/shielddns/releases)
[![CI](https://github.com/ruhul-amin-xxl/shielddns/actions/workflows/ci.yml/badge.svg)](https://github.com/ruhul-amin-xxl/shielddns/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![Platforms](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS%20%7C%20Android-lightgrey)](#download)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**424,662 block rules out of the box** · **Auto-updating rules & app** · **Android app included** · **No account, no cloud, no telemetry**

[Download v2.0.0](#download) · [Quick Start](#quick-start) · [Android App](#android-app) · [Whole-Home Setup](#whole-home-setup-lan--router) · [FAQ](#faq)

</div>

---

## Why ShieldDNS?

Most ad blockers only protect one browser. ShieldDNS protects **every device on your network** — phones, TVs, consoles, IoT gadgets — by refusing to resolve the domains that serve ads, trackers and malware in the first place.

It ships with three large, maintained blocklists enabled by default (**StevenBlack Hosts + AdGuard DNS Filter + oisd Big**), so it blocks properly from the first minute — no manual list hunting, no empty starter config. Rules refresh automatically every 12 hours, and the app itself checks for new releases.

Everything runs locally on your own hardware. Your DNS queries are never sent to a ShieldDNS cloud, because there isn't one.

## Features

### 🚫 Blocking that actually works out of the box
- **424,662 rules loaded by default** (verified live: `doubleclick.net`, `ads.doubleclick.net`, `googlesyndication.com` and `pagead2.googlesyndication.com` all return `0.0.0.0`, including `AAAA` queries)
- Three maintained feeds: **StevenBlack Hosts**, **AdGuard DNS Filter**, **oisd Big**
- **Rules auto-update every 12 hours** (`blocklistUpdateHours`), downloaded in parallel at startup; a failed feed warns and falls back to its cached copy instead of breaking everything
- Adblock (`||domain^`, `@@||allow^`, `$important`), Hosts (`0.0.0.0 domain`) and wildcard (`*.domain`) list formats, plus your own local `custom-blocklist.txt`
- **DoH-bypass guard** — the `use-application-dns.net` canary returns `NXDOMAIN` and known third-party DoH provider domains are blocked, so browsers and Android Private DNS can't silently route around ShieldDNS

### 🔄 Auto-updating app
- Checks GitHub Releases on startup and tells you when a new version is available
- `shielddns update` command on desktop; the Android app checks on launch and offers the new APK
- Rules update themselves on every platform — set it up once and forget it

### 📱 Android app
- One-tap **START / STOP** protection, no root required
- DNS-only `VpnService`: points your phone at ad-blocking DNS (AdGuard `94.140.14.14` by default, or your own ShieldDNS machine's LAN IP) — **no traffic tunnel**, near-zero battery use
- Live rules counter, refreshed automatically every 12 hours
- Built-in update check with one-tap APK download

### 🖥️ Cross-platform, single binary
- **Windows, Linux and macOS** (amd64 + arm64), plus the Android APK
- Pure Go, **zero external dependencies** — one file, nothing to install alongside it
- Easy installers: one-line shell script, PowerShell script, or double-click `run-shielddns.bat` on Windows

### 🔒 Security & privacy shields
- **CNAME cloaking uncloaker** — catches first-party tracker aliases (e.g. `metrics.shop.com → tracker.doubleclick.net`)
- **DNS rebinding guard** — refuses public domains resolving to loopback / private / CGNAT / link-local addresses, with exemptions for your homelab
- **DGA & DNS-tunneling detector** — entropy-based heuristic (`off` / `alert` / `block`) for malware domains and data-exfiltration tunnels
- Per-client rate limiting, optional webhook threat alerts
- Per-client CIDR profiles, SafeSearch enforcement, one-click service blocker (12 categories), bedtime/focus schedules
- Wildcard local DNS rewrites (`*.home.lab → 192.168.1.10`) for split-horizon homelab DNS

### ⚡ Performance & observability
- Multi-protocol upstreams: **DoH, DoT, TCP, UDP** with `fastest` racing, `failover` or `round-robin` routing
- LRU cache with optimistic serve-stale — sub-millisecond cache hits
- Embedded real-time web dashboard + REST API, live query log with one-click Block/Allow
- Native Prometheus `/metrics` endpoint, ready for Grafana
- CLI diagnostics: `shielddns test <domain>`, `shielddns check`, `shielddns bench`

## Download

Latest release: **[v2.0.0](https://github.com/ruhul-amin-xxl/shielddns/releases/tag/v2.0.0)** · [All releases](https://github.com/ruhul-amin-xxl/shielddns/releases)

| Platform | Download | Notes |
| :--- | :--- | :--- |
| 📱 **Android** | [shielddns-android.apk](https://github.com/ruhul-amin-xxl/shielddns/releases/download/v2.0.0/shielddns-android.apk) (7.63 MB) | One-tap protection, no root |
| 🪟 **Windows** (64-bit) | [shielddns-v2.0.0-windows-amd64.exe](https://github.com/ruhul-amin-xxl/shielddns/releases/download/v2.0.0/shielddns-v2.0.0-windows-amd64.exe) (4.8 MB) | Most PCs |
| 🪟 **Windows** (ARM) | [shielddns-v2.0.0-windows-arm64.exe](https://github.com/ruhul-amin-xxl/shielddns/releases/download/v2.0.0/shielddns-v2.0.0-windows-arm64.exe) (4.38 MB) | Snapdragon / ARM laptops |
| 🐧 **Linux** (64-bit) | [shielddns-v2.0.0-linux-amd64](https://github.com/ruhul-amin-xxl/shielddns/releases/download/v2.0.0/shielddns-v2.0.0-linux-amd64) (4.69 MB) | Desktops, servers, VPS |
| 🐧 **Linux** (ARM64) | [shielddns-v2.0.0-linux-arm64](https://github.com/ruhul-amin-xxl/shielddns/releases/download/v2.0.0/shielddns-v2.0.0-linux-arm64) (4.34 MB) | Raspberry Pi 4/5, ARM boards |
| 🍎 **macOS** (Apple Silicon) | [shielddns-v2.0.0-darwin-arm64](https://github.com/ruhul-amin-xxl/shielddns/releases/download/v2.0.0/shielddns-v2.0.0-darwin-arm64) (4.36 MB) | M1/M2/M3/M4 Macs |
| 🍎 **macOS** (Intel) | [shielddns-v2.0.0-darwin-amd64](https://github.com/ruhul-amin-xxl/shielddns/releases/download/v2.0.0/shielddns-v2.0.0-darwin-amd64) (4.63 MB) | Intel Macs |
| ⚙️ **Installers** | [install.sh](https://github.com/ruhul-amin-xxl/shielddns/releases/download/v2.0.0/install.sh) · [install.ps1](https://github.com/ruhul-amin-xxl/shielddns/releases/download/v2.0.0/install.ps1) · [run-shielddns.bat](https://github.com/ruhul-amin-xxl/shielddns/releases/download/v2.0.0/run-shielddns.bat) | One-line / double-click setup |
| 🔐 **Checksums** | [checksums.txt](https://github.com/ruhul-amin-xxl/shielddns/releases/download/v2.0.0/checksums.txt) | SHA-256 for every asset |

## Quick Start

### 🪟 Windows — easiest
1. Download [`shielddns-v2.0.0-windows-amd64.exe`](https://github.com/ruhul-amin-xxl/shielddns/releases/download/v2.0.0/shielddns-v2.0.0-windows-amd64.exe) and [`run-shielddns.bat`](https://github.com/ruhul-amin-xxl/shielddns/releases/download/v2.0.0/run-shielddns.bat) into the same folder.
2. Double-click **`run-shielddns.bat`**. Windows SmartScreen may warn about an unsigned app — choose **More info → Run anyway**.
3. ShieldDNS downloads its blocklists (first run takes a few seconds), then serves DNS on `127.0.0.1:5353` with a dashboard at **http://127.0.0.1:3080/**.
4. Point this PC at it: **Settings → Network & Internet → your adapter → DNS server assignment → Manual** → IPv4 DNS `127.0.0.1`. (For whole-home blocking, see [LAN setup](#whole-home-setup-lan--router) instead.)

Or with PowerShell:
```powershell
irm https://raw.githubusercontent.com/ruhul-amin-xxl/shielddns/main/scripts/install.ps1 | iex
```

### 🐧 Linux / 🍎 macOS — one line
```bash
curl -fsSL https://raw.githubusercontent.com/ruhul-amin-xxl/shielddns/main/scripts/install.sh | sh
shielddns run
```
Then open **http://127.0.0.1:3080/** for the dashboard. Prefer manual? Download the binary for your platform from the [table above](#download), `chmod +x` it, and run it.

### 📱 Android
See [Android App](#android-app) below — install the APK, tap START, done.

### 🐳 Docker
```bash
docker compose up -d
```

### 🔨 Build from source
```bash
git clone https://github.com/ruhul-amin-xxl/shielddns.git
cd shielddns
go build -ldflags "-s -w" -o shielddns ./cmd/shielddns
./shielddns run
```
Requires Go 1.22+. Zero external dependencies — nothing else to fetch.

### First-run commands
```bash
shielddns init     # create shielddns.json + custom-blocklist.txt
shielddns check    # validate config and loaded rules
shielddns run      # DNS on 127.0.0.1:5353, dashboard + DoH + /metrics on 127.0.0.1:3080
shielddns test ads.doubleclick.net   # offline rule/threat trace for a domain
shielddns update   # check for a newer ShieldDNS release
shielddns version  # print version
```

**Verify it's blocking:**
```bash
dig @127.0.0.1 -p 5353 doubleclick.net   # → 0.0.0.0  (blocked)
dig @127.0.0.1 -p 5353 github.com        # → real IP  (allowed)
```

## Android App

1. Download [`shielddns-android.apk`](https://github.com/ruhul-amin-xxl/shielddns/releases/download/v2.0.0/shielddns-android.apk) and install it (allow "install from this source" when Android asks — the APK is distributed outside the Play Store).
2. Open ShieldDNS and tap **START PROTECTION**.
3. Allow the Android VPN prompt. This is a **DNS-only** VPN: it only redirects DNS lookups to ad-blocking resolvers — your traffic is **not** tunnelled through any server, and battery impact is near zero.
4. By default the phone uses AdGuard DNS (`94.140.14.14`). If you run ShieldDNS on a PC/server at home, enter that machine's LAN IP in the app instead to use your own rules, dashboard and stats.
5. Tap **STOP** anytime to turn protection off.

The app shows the live block-rule count, refreshes rules automatically every 12 hours, and checks for app updates on launch.

> **Tip:** Turn off Android **Private DNS** (Settings → Network & Internet → Private DNS → Off) while using the app, otherwise Android may bypass it. The same applies to browser "Secure DNS" (DoH) settings.

## Whole-Home Setup (LAN / Router)

Running ShieldDNS on one always-on machine (PC, Raspberry Pi, home server) can protect **every device on your Wi-Fi** — including smart TVs and consoles that can't run ad blockers.

1. **Run in LAN mode** (listen on all interfaces, standard DNS port):
   ```bash
   shielddns run --dns 0.0.0.0:53 --http 0.0.0.0:3080
   ```
   On Linux, port 53 may need `sudo` or `setcap`. A ready-to-edit config is in [`shielddns.lan.example.json`](shielddns.lan.example.json) — copy it to `shielddns.json` and adjust.
2. **Give the ShieldDNS machine a fixed LAN IP** — set a DHCP reservation in your router (e.g. `192.168.0.10`) so its address never changes.
3. **Point your router's DHCP DNS at ShieldDNS:** in the router admin page, find DHCP/LAN settings and set the DNS server handed to clients to the ShieldDNS IP (primary: `192.168.0.10`). Leave the secondary empty or set it to the same IP — **do not** add a public secondary like `8.8.8.8`, or clients will bypass blocking whenever they feel like it.
4. **Reconnect devices to Wi-Fi** so they pick up the new DNS server.
5. **Verify** from a phone or PC on the network:
   ```bash
   dig @192.168.0.10 doubleclick.net   # → 0.0.0.0
   dig @192.168.0.10 github.com        # → resolves normally
   ```
   Also check the device's Wi-Fi details show DNS = `192.168.0.10`.
6. **Disable bypasses:** turn off Android Private DNS and browser Secure DNS (DoH) on clients. ShieldDNS's DoH-canary guard helps, but a manually configured Private DNS hostname will still route around it.

> ⚠️ **Keep the ShieldDNS machine on.** If it sleeps or shuts down, every device using it loses DNS (pages stop loading). Use an always-on device — a Raspberry Pi is ideal — or keep your router's own ad-blocking DNS (e.g. AdGuard `94.140.14.14`) as the fallback plan for when the PC is off.

## Auto-Updates

| What | How | Frequency |
| :--- | :--- | :--- |
| **Block rules** | StevenBlack + AdGuard + oisd feeds re-downloaded automatically; failed feeds fall back to cache | Every 12 hours (`blocklistUpdateHours`) |
| **Desktop app** | Checks GitHub Releases on startup; run `shielddns update` anytime | On start / on demand |
| **Android app** | Checks on launch, one-tap APK download | On launch |

## Screenshots

<!-- TODO: add real screenshots here -->
| Dashboard | Android App | Query Log |
| :---: | :---: | :---: |
| _Screenshot coming soon_ (`docs/screenshots/dashboard.png`) | _Screenshot coming soon_ (`docs/screenshots/android.png`) | _Screenshot coming soon_ (`docs/screenshots/query-log.png`) |

## ShieldDNS vs. AdGuard Home

| Feature | ShieldDNS | AdGuard Home |
| :--- | :---: | :---: |
| External dependencies | **Zero (pure Go stdlib)** | 100+ Go & JS build deps |
| 400k+ rules enabled by default | ✅ | Manual list setup |
| Android companion app | ✅ | ❌ |
| CNAME cloaking uncloaker | ✅ Built-in | Partial |
| DNS rebinding guard | ✅ Built-in | ❌ |
| DGA / tunneling detector | ✅ Built-in | ❌ |
| UDP / TCP / DoH server + DoH/DoT upstreams | ✅ | ✅ |
| Web dashboard + Prometheus `/metrics` | ✅ Native | Exporter required |
| Offline rule tracer CLI | ✅ `shielddns test` | ❌ |

## CLI Reference

| Command | Description |
| :--- | :--- |
| `shielddns init [dir]` | Scaffold `shielddns.json` and starter `custom-blocklist.txt` |
| `shielddns run` | Run DNS (UDP/TCP), DoH server, web dashboard and `/metrics` |
| `shielddns test <domain>` | Dry-run trace of filter rules, services, rewrites and DGA/tunneling score |
| `shielddns check` | Validate `shielddns.json` and all configured blocklist files |
| `shielddns bench` | Local filter & cache throughput micro-benchmark |
| `shielddns update` | Check GitHub Releases for a newer version |
| `shielddns version` | Display ShieldDNS version |

## FAQ

**Will this block YouTube / Facebook / Instagram in-app ads?**
No — and no DNS blocker can. Those ads are served from the same domains as the videos and posts themselves, so blocking the domain would break the app. ShieldDNS blocks ads, trackers and malware on dedicated ad/tracking domains across websites and apps, which is the large majority of web advertising. For in-app ads you need the platform's own premium tier or a client-side blocker where available.

**Ads still show up. What did I do wrong?**
Check, in order: (1) Is the device actually using ShieldDNS? Look at its Wi-Fi DNS value — if it shows your router or `8.8.8.8`, it never asked ShieldDNS. (2) Did you reconnect to Wi-Fi after changing router DHCP DNS? Old leases keep old DNS. (3) Is Android Private DNS or browser Secure DNS (DoH) on? Those bypass local DNS entirely. (4) Is the ShieldDNS machine awake and reachable at its fixed IP? (5) Is the ad coming from the same domain as the content (see above)?

**Why is there no public secondary DNS in the setup guide?**
Because clients freely switch between primary and secondary. A public secondary like `8.8.8.8` means roughly half your queries skip blocking. Use ShieldDNS as the only DNS, or run a second ShieldDNS instance as the secondary.

**Does ShieldDNS see or log my browsing?**
It runs on your own hardware and sends nothing anywhere. The dashboard query log is stored locally in memory for your own inspection. Upstream resolvers (DoH/DoT by default) see the queries ShieldDNS forwards to them, exactly as with any DNS setup — choose upstreams you trust in the config.

**Will it slow down my internet?**
No. DNS lookups are tiny, cached answers return in under a millisecond, and blocked ad domains actually make pages load *faster* by skipping ad payloads entirely. Running it on your LAN also avoids the round-trip to a distant public resolver.

**What happens if the ShieldDNS machine turns off?**
Devices pointed at it lose DNS until it returns or you change their DNS back. That's why an always-on host (Raspberry Pi, home server, NAS) is recommended for whole-home mode. The Android app and per-PC mode don't have this issue.

**Can I add my own blocked/allowed domains?**
Yes — edit `custom-blocklist.txt` (Hosts or Adblock syntax), use the dashboard's rule editor, or click Block/Allow directly in the query log. Allow rules (`@@||domain^`) win over block rules.

**Is the Android VPN safe? Does it tunnel my traffic?**
It is a DNS-only VPN profile: Android requires the VPN API to intercept DNS, but ShieldDNS does not route, inspect or tunnel your actual traffic, and there is no ShieldDNS server involved. Turn it off anytime with STOP, or remove it in Android's VPN settings.

**Windows says "Windows protected your PC". Is it a virus?**
That's SmartScreen reacting to an unsigned binary from a small open-source project, not a detection. Verify the download against [`checksums.txt`](https://github.com/ruhul-amin-xxl/shielddns/releases/download/v2.0.0/checksums.txt), review the source here, or build it yourself from source — then choose **More info → Run anyway** if you're satisfied.

## Architecture

```text
shielddns/
├── cmd/shielddns/         # CLI binary entrypoint
├── android/               # Kotlin Android app (DNS-only VpnService)
├── internal/
│   ├── dnsmsg/            # Zero-dep RFC-1035 / EDNS0 wire codec
│   ├── cache/             # LRU cache with optimistic serve-stale
│   ├── filter/            # Adblock/Hosts/wildcard engine, services, schedules, rewrites
│   ├── security/          # CNAME uncloaking, rebinding guard, DGA detector, rate limiter
│   ├── upstream/          # DoH, DoT, TCP & UDP resolver (fastest/failover/round-robin)
│   ├── update/            # GitHub Releases auto-update check
│   ├── analytics/         # Query log, threat feed, Prometheus exporter
│   ├── engine/            # Core DNS pipeline + UDP/TCP server
│   ├── web/               # Embedded dashboard, REST API, DoH & JSON /resolve
│   ├── config/            # JSON config loader & validator
│   └── cli/               # CLI commands & benchmark runner
├── scripts/               # install.sh, install.ps1, run-shielddns.bat
├── Dockerfile             # Minimal multi-stage container image
└── .github/workflows/     # CI + cross-platform releases (incl. Android APK)
```

## Development

```bash
go vet ./...
go test -v -race ./...
go run ./cmd/shielddns bench
```

## Contributing

Contributions are welcome — bug reports, blocklist suggestions, platform fixes and docs improvements alike. Please read [CONTRIBUTING.md](CONTRIBUTING.md) first, keep changes dependency-free (pure Go standard library), and include tests for new filtering or protocol behaviour.

Found a security issue? Please follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## License

MIT © [ruhul-amin-xxl](https://github.com/ruhul-amin-xxl) — see [LICENSE](LICENSE).

---

<div align="center">

**ShieldDNS** — your network, your rules, no ads invited. 🛡️

</div>
