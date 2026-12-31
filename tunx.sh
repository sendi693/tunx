#!/bin/bash
set -e
umask 077

mkdir -p "$HOME/.tunx"
BIN="$HOME/.tunx/tunx"

fetch_url() {
  case "$1" in
    https://*) ;;
    *) echo "refusing non-HTTPS download URL: $1" >&2; return 1 ;;
  esac
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 300 "$1" -o "$2"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$2" --timeout=30 "$1"
  else
    echo "curl or wget is required to download tunx" >&2; return 1
  fi
}

verify_sha256() {
  expected="$(printf '%s' "${TUNX_BIN_SHA256:-}" | tr '[:upper:]' '[:lower:]' | sed 's/^sha256://; s/[[:space:]]//g')"
  if [ -z "$expected" ] && fetch_url "${2}.sha256" "$3/tunx.sha256" 2>/dev/null; then
    asset="${2%%\?*}"
    asset="${asset%%#*}"
    asset="${asset##*/}"
    expected="$(awk -v asset="$asset" '
      { sub(/\r$/, "") }
      /^[[:space:]]*$/ { next }
      {
        lines++
        h = tolower($1)
        sub(/^sha256:/, "", h)
        if (length(h) != 64 || h !~ /^[0-9a-f]+$/) next
        if (NF == 1) {
          if (bare == "") bare = h
          next
        }
        f = $2
        sub(/^\*/, "", f)
        sub(/^.*\//, "", f)
        if (f == asset) {
          print h
          found = 1
          exit
        }
      }
      END {
        if (!found && lines == 1 && bare != "") print bare
      }
    ' "$3/tunx.sha256")"
  fi
  if ! printf '%s' "$expected" | grep -Eq '^[0-9a-f]{64}$'; then
    [ "${TUNX_ALLOW_UNVERIFIED:-0}" = "1" ] && return 0
    echo "tunx SHA-256 checksum unavailable; set TUNX_BIN_SHA256 or TUNX_ALLOW_UNVERIFIED=1" >&2; return 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then actual="$(sha256sum "$1" | awk '{print tolower($1)}')"
  elif command -v shasum >/dev/null 2>&1; then actual="$(shasum -a 256 "$1" | awk '{print tolower($1)}')"
  else echo "sha256sum or shasum is required to verify tunx" >&2; return 1; fi
  [ "$actual" = "$expected" ] || { echo "tunx SHA-256 mismatch: got $actual, want $expected" >&2; return 1; }
}

if [ ! -x "$BIN" ]; then
  case "$(uname -m)" in
    x86_64|amd64) ARCH="amd64" ;; arm64|aarch64) ARCH="arm64" ;;
    *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
  esac
  SCRIPT_DIR=""
  [ -n "${BASH_SOURCE[0]}" ] && [ -f "${BASH_SOURCE[0]}" ] && SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)"
  stage="$(mktemp -d "$HOME/.tunx/.update.XXXXXXXX")"
  trap 'rm -rf -- "$stage"' EXIT
  if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/go.mod" ] && command -v go >/dev/null 2>&1; then
    (cd "$SCRIPT_DIR" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$stage/tunx" ./cmd/tunx)
  else
    BIN_URL="${TUNX_BIN_URL:-https://github.com/${TUNX_REPO:?set TUNX_REPO=owner/repo or TUNX_BIN_URL}/releases/latest/download/tunx-linux-${ARCH}}"
    fetch_url "$BIN_URL" "$stage/tunx"
    verify_sha256 "$stage/tunx" "$BIN_URL" "$stage"
  fi
  chmod 0700 "$stage/tunx"
  "$stage/tunx" version
  mv -f -- "$stage/tunx" "$BIN"
  rm -rf -- "$stage"
  trap - EXIT
fi

case "${1:-}" in
  --update-tunx) exec "$BIN" self-update ;;
  --rollback-tunx) exec "$BIN" self-rollback ;;
  --backup-tunx) exec "$BIN" backup ;;
  *) exec "$BIN" "$@" ;;
esac
