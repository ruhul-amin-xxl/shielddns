# Contributing to ShieldDNS

Contributions are welcome! ShieldDNS is committed to staying **single-binary, fast, auditable, and zero-dependency** (Go standard library only).

## Development Workflow

```bash
git clone https://github.com/ruhul-amin-xxl/shielddns.git
cd shielddns
go vet ./...
go test -v -race ./...
```

## Guidelines

1. Keep `go.mod` dependency-free.
2. Add unit or integration tests for every new DNS record type, filter rule format, or security shield.
3. Ensure `go vet ./...`, `go test -race ./...`, and `gofmt -l .` pass cleanly before opening a PR.
