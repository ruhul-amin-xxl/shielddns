# Changelog

## [Unreleased]

### Fixed
- Ad blocking barely worked out of the box: the default config had no remote
  blocklists and `shielddns init` replaced them with only the local list, so
  just the ~81 built-in starter rules were active. StevenBlack Hosts, AdGuard
  DNS Filter, and oisd Big (300,000+ rules) are now enabled by default, merged
  into existing configs on load, downloaded in parallel at startup, and
  auto-updated every 12 hours (`blocklistUpdateHours`). A failed feed now
  warns and falls back to its cached copy instead of aborting the reload.
- DoH bypass: `use-application-dns.net` now returns NXDOMAIN
  (`blockDohCanary`, on by default) and known third-party DoH provider
  domains are blocked, so browsers keep using ShieldDNS.
- Parser: `$badfilter` rules no longer block by themselves; leading-dot
  rules (`.example.com^`) now match correctly.
- Startup banner warns when DNS is bound to localhost only and explains LAN
  mode (`--dns 0.0.0.0:53` + router DHCP DNS); hourly stats and blocklist
  auto-update results are logged. Added `shielddns.lan.example.json`.

## [0.1.0] - 2026-12-12

### Added
- Zero-dependency RFC-1035 DNS wire parser & serializer with compression pointer loop protection.
- Multi-protocol DNS server (UDP, TCP, RFC-8484 DoH `/dns-query`, JSON `/resolve`).
- Multi-protocol upstream forwarder (DoH, DoT, TCP, UDP) with `fastest`, `failover`, and `round-robin` routing plus EMA latency tracking.
- High-speed `O(labels)` filtering engine supporting Adblock (`||`, `@@`, `$important`), Hosts, and wildcard blocklists with bundled offline privacy shield.
- Security Shields: CNAME Cloaking Uncloaker, DNS Rebinding Attack Guard, Heuristic DGA & DNS-Tunneling Entropy Detector, Per-Client Token-Bucket Rate Limiter, and JSON Threat Webhooks.
- Per-client CIDR profiles, SafeSearch enforcement, 12-category One-Click Service Blocker, overnight/daytime schedules, and wildcard local DNS rewrites.
- Thread-safe LRU DNS cache with Optimistic Serve-Stale background refresh.
- Embedded dark-mode Web Dashboard, Admin REST API (optional Bearer token auth), and Prometheus `/metrics`.
- CLI tools: `init`, `run`, `test`, `check`, `bench`, `version`.
