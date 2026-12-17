#!/bin/sh
# ShieldDNS one-line installer (Linux/macOS)
#
#   curl -fsSL https://raw.githubusercontent.com/ruhul-amin-xxl/shielddns/main/scripts/install.sh | sh
#
# No GitHub API calls (the unauthenticated API rate-limits with HTTP 403,
# which used to leave the version empty and the download URL broken).
# Instead: try the versionless asset on the latest release, and fall back
# to a pinned known-good release. Override with SHIELDDNS_VERSION=vX.Y.Z.
set -eu

REPO="ruhul-amin-xxl/shielddns"
# Pinned fallback if "latest" has no versionless asset yet.
# Update this on every release.
FALLBACK_TAG="v2.0.0"

OS=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$OS" in
  linux|darwin) ;;
  *) echo "Error: unsupported OS '$OS'. ShieldDNS supports Linux and macOS here; use install.ps1 on Windows." >&2; exit 1 ;;
esac
ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "Error: unsupported architecture '$ARCH' (need x86_64 or arm64)." >&2; exit 1 ;;
esac

# --- warn about an existing (possibly ancient) install -------------------
OLD_BIN=$(command -v shielddns 2>/dev/null || true)
if [ -n "$OLD_BIN" ]; then
  OLD_VER=$("$OLD_BIN" version 2>/dev/null || echo "unknown version")
  echo "Found existing ShieldDNS: $OLD_BIN ($OLD_VER) — it will be replaced."
fi

# --- download (latest versionless asset, then pinned fallback) -----------
TMP=$(mktemp "${TMPDIR:-/tmp}/shielddns.XXXXXX")
trap 'rm -f "$TMP"' EXIT INT TERM

download() { # $1 = url
  if command -v curl >/dev/null 2>&1; then
    curl -fsL --retry 2 -o "$TMP" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$TMP" "$1"
  else
    echo "Error: need curl or wget to download ShieldDNS." >&2
    return 1
  fi
}

try_url() { # $1 = url, $2 = label
  echo "Downloading ShieldDNS ($2) for $OS/$ARCH..."
  if download "$1"; then
    return 0
  fi
  echo "  not available: $1" >&2
  return 1
}

GOT=""
if [ -n "${SHIELDDNS_VERSION:-}" ]; then
  TAG="$SHIELDDNS_VERSION"
  case "$TAG" in v*) ;; *) TAG="v$TAG" ;; esac
  if try_url "https://github.com/$REPO/releases/download/$TAG/shielddns-$TAG-$OS-$ARCH" "$TAG"; then GOT="$TAG"; fi
  if [ -z "$GOT" ] && try_url "https://github.com/$REPO/releases/download/$TAG/shielddns-$OS-$ARCH" "$TAG"; then GOT="$TAG"; fi
else
  if try_url "https://github.com/$REPO/releases/latest/download/shielddns-$OS-$ARCH" "latest"; then GOT="latest"; fi
  if [ -z "$GOT" ] && try_url "https://github.com/$REPO/releases/download/$FALLBACK_TAG/shielddns-$FALLBACK_TAG-$OS-$ARCH" "$FALLBACK_TAG fallback"; then GOT="$FALLBACK_TAG"; fi
fi

if [ -z "$GOT" ]; then
  echo "Error: could not download ShieldDNS. Check your connection, or grab a binary manually:" >&2
  echo "  https://github.com/$REPO/releases" >&2
  exit 1
fi

# --- verify the download before touching any existing binary -------------
SIZE=$(wc -c < "$TMP" | tr -d ' ')
if [ "$SIZE" -lt 1000000 ]; then
  echo "Error: downloaded file is only $SIZE bytes — that is not a ShieldDNS binary. Aborting, nothing changed." >&2
  exit 1
fi
chmod +x "$TMP"
NEW_VER=$("$TMP" version 2>/dev/null || true)
case "$NEW_VER" in
  shielddns\ [0-9]*.[0-9]*.[0-9]*) ;;
  *)
    echo "Error: downloaded binary did not report a valid version (got: '${NEW_VER:-nothing}'). Aborting, nothing changed." >&2
    exit 1 ;;
esac
if [ "$NEW_VER" = "shielddns 0.1.0" ]; then
  echo "Error: downloaded binary is the ancient 0.1.0 build. Aborting, nothing changed." >&2
  exit 1
fi
echo "Verified download: $NEW_VER ($SIZE bytes)"

# --- install --------------------------------------------------------------
if [ -n "${SHIELDDNS_INSTALL_DIR:-}" ]; then
  DEST_DIR="$SHIELDDNS_INSTALL_DIR"
  mkdir -p "$DEST_DIR"
  mv "$TMP" "$DEST_DIR/shielddns"
elif [ -w /usr/local/bin ]; then
  DEST_DIR="/usr/local/bin"
  mv "$TMP" "$DEST_DIR/shielddns"
elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
  DEST_DIR="/usr/local/bin"
  sudo mv "$TMP" "$DEST_DIR/shielddns"
else
  DEST_DIR="$HOME/.local/bin"
  mkdir -p "$DEST_DIR"
  mv "$TMP" "$DEST_DIR/shielddns"
fi
chmod +x "$DEST_DIR/shielddns" 2>/dev/null || sudo chmod +x "$DEST_DIR/shielddns"
trap - EXIT INT TERM

# Remove a stale copy elsewhere that would shadow the new one in PATH.
for STALE in "$OLD_BIN" "$HOME/go/bin/shielddns" "$HOME/.local/bin/shielddns" "/usr/local/bin/shielddns"; do
  if [ "$STALE" != "$DEST_DIR/shielddns" ] && [ -e "$STALE" ]; then
    if rm -f "$STALE" 2>/dev/null; then
      echo "Removed old ShieldDNS copy: $STALE"
    else
      echo "Warning: old ShieldDNS copy still at $STALE — remove it so it cannot shadow the new one:"
      echo "  sudo rm $STALE"
    fi
  fi
done
hash -r 2>/dev/null || true

echo ""
echo "Installed: $("$DEST_DIR/shielddns" version) -> $DEST_DIR/shielddns"
case ":$PATH:" in
  *":$DEST_DIR:"*) ;;
  *) echo "Note: $DEST_DIR is not on your PATH. Add it:  export PATH=\"$DEST_DIR:\$PATH\"" ;;
esac
echo "Run: shielddns init && shielddns run"
echo "LAN mode (whole home): shielddns run --dns 0.0.0.0:53"
