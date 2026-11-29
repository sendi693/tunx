#!/bin/bash
set -e

mkdir -p "$HOME/.tunx"
BIN="$HOME/.tunx/tunx"

case "$(uname -m)" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

SCRIPT_DIR=""
if [ -n "${BASH_SOURCE[0]}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)"
fi

if [ ! -x "$BIN" ]; then
  if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/go.mod" ] && command -v go >/dev/null 2>&1; then
    (cd "$SCRIPT_DIR" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$BIN" ./cmd/tunx)
  else
    BIN_URL="${TUNX_BIN_URL:-https://github.com/${TUNX_REPO:?set TUNX_REPO=owner/repo or TUNX_BIN_URL}/releases/latest/download/tunx-linux-${ARCH}}"
    if command -v curl >/dev/null 2>&1; then
      curl -fsSL "$BIN_URL" -o "$BIN"
    elif command -v wget >/dev/null 2>&1; then
      wget -qO "$BIN" "$BIN_URL"
    else
      echo "curl or wget is required to download tunx" >&2
      exit 1
    fi
    chmod +x "$BIN"
  fi
fi

exec "$BIN" "$@"
