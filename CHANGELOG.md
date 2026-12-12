# Changelog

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
