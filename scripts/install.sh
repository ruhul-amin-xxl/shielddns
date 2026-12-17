#!/bin/sh
# ShieldDNS one-line installer (Linux/macOS)
set -e
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m); case "$ARCH" in x86_64) ARCH=amd64;; aarch64|arm64) ARCH=arm64;; esac
TAG=$(curl -fsSL https://api.github.com/repos/ruhul-amin-xxl/shielddns/releases/latest | grep '"tag_name"' | cut -d'"' -f4)
echo "Installing ShieldDNS $TAG for $OS/$ARCH..."
curl -fsSL -o /tmp/shielddns "https://github.com/ruhul-amin-xxl/shielddns/releases/download/$TAG/shielddns-$TAG-$OS-$ARCH"
chmod +x /tmp/shielddns
sudo mv /tmp/shielddns /usr/local/bin/shielddns 2>/dev/null || mv /tmp/shielddns "$HOME/.local/bin/shielddns"
echo "Done! Run: shielddns init && shielddns run"
echo "LAN mode (whole home): shielddns run --dns 0.0.0.0:53"
