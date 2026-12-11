#!/bin/sh
# UpdateTLS Official One-Line Offline Host Probe Runner
# Source & Audit: https://github.com/web-casa/updatetls
#
# Security & Privacy Guarantees:
#   1. Zero global install & zero root required (extracts into mktemp -d, cleans up on exit).
#   2. Mandatory SHA-256 archive integrity verification against release SHA256SUMS over HTTPS
#      before extracting or executing (use GitHub SLSA provenance attestations for signer auth).
#   3. Zero external telemetry uploaded, zero config edits, zero service restarts. By default
#      `updatetls probe` performs bounded local loopback (127.0.0.1/[::1]) handshakes on discovered
#      encrypted ports (pass `--auto-targets=false` for zero local socket connections).
#
# Usage:
#   curl -fsSL https://updatetls.com/probe.sh | sh
#   curl -fsSL https://updatetls.com/probe.sh | sh -s -- --redact
#   curl -fsSL https://updatetls.com/probe.sh | sh -s -- --auto-targets=false
#   curl -fsSL https://updatetls.com/probe.sh | sh -s -- --format html,cdx --out ./my-audit

set -eu

VER="${UPDATETLS_VERSION:-v2.18.0}"
if ! printf '%s\n' "$VER" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9._-]+)?$'; then
  echo "[updatetls] ERROR: invalid UPDATETLS_VERSION '$VER' (expected strict semver vX.Y.Z)" >&2
  exit 1
fi

RAW_OS="$(uname -s 2>/dev/null || echo unknown)"
case "$RAW_OS" in
  Linux|linux)   OS="linux" ;;
  Darwin|darwin) OS="darwin" ;;
  *)
    echo "[updatetls] ERROR: unsupported operating system '$RAW_OS' (supported: Linux, macOS)" >&2
    exit 1
    ;;
esac

RAW_ARCH="$(uname -m 2>/dev/null || echo unknown)"
case "$RAW_ARCH" in
  x86_64|amd64)        ARCH="amd64" ;;
  aarch64|arm64)       ARCH="arm64" ;;
  loongarch64|loong64) ARCH="loong64" ;;
  *)
    echo "[updatetls] ERROR: unsupported CPU architecture '$RAW_ARCH' (supported: amd64, arm64, loong64)" >&2
    exit 1
    ;;
esac

if [ "$OS" = "darwin" ] && [ "$ARCH" = "loong64" ]; then
  echo "[updatetls] ERROR: darwin/loong64 is not a valid target" >&2
  exit 1
fi

ARCHIVE="updatetls_${VER}_${OS}_${ARCH}.tar.gz"
BASE_URL="${UPDATETLS_RELEASE_BASE:-https://github.com/web-casa/updatetls/releases/download}"
case "$BASE_URL" in
  https://*) ;;
  file://*)
    if [ "${UPDATETLS_INSECURE_LOCAL_TEST:-0}" != "1" ]; then
      echo "[updatetls] ERROR: file:// UPDATETLS_RELEASE_BASE requires UPDATETLS_INSECURE_LOCAL_TEST=1" >&2
      exit 1
    fi
    ;;
  *)
    echo "[updatetls] ERROR: UPDATETLS_RELEASE_BASE must use https:// (got '$BASE_URL')" >&2
    exit 1
    ;;
esac
ARCHIVE_URL="${BASE_URL}/${VER}/${ARCHIVE}"
SUMS_URL="${BASE_URL}/${VER}/SHA256SUMS"

download_file() {
  url="$1"
  dest="$2"
  if command -v curl >/dev/null 2>&1; then
    case "$url" in
      https://*)
        curl -fsSL --proto '=https' --tlsv1.2 --retry 2 --connect-timeout 10 --max-time 120 --max-filesize 104857600 "$url" -o "$dest"
        ;;
      *)
        curl -fsSL --max-time 30 "$url" -o "$dest"
        ;;
    esac
  elif command -v wget >/dev/null 2>&1; then
    case "$url" in
      https://*)
        wget -q --https-only -T 30 -O "$dest" "$url"
        ;;
      *)
        echo "[updatetls] ERROR: wget requires an https:// URL" >&2
        exit 1
        ;;
    esac
  else
    echo "[updatetls] ERROR: neither 'curl' nor 'wget' is installed." >&2
    exit 1
  fi
}

compute_sha256() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$file" | awk '{print tolower($NF)}'
  else
    echo "[updatetls] ERROR: no SHA-256 verification tool found (need sha256sum, shasum, or openssl)." >&2
    exit 1
  fi
}

TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t updatetls)"
if [ -z "$TMP_DIR" ] || [ ! -d "$TMP_DIR" ]; then
  echo "[updatetls] ERROR: failed to create secure temporary directory via mktemp." >&2
  exit 1
fi
cleanup() {
  if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT INT TERM

echo "[updatetls] Downloading static probe ${VER} (${OS}/${ARCH})..."
download_file "$ARCHIVE_URL" "$TMP_DIR/$ARCHIVE"
download_file "$SUMS_URL" "$TMP_DIR/SHA256SUMS"

EXPECTED_SHA="$(awk -v target="$ARCHIVE" '$2 == target || $2 == ("*" target) { print tolower($1); exit }' "$TMP_DIR/SHA256SUMS")"
case "$EXPECTED_SHA" in
  [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
  *)
    echo "[updatetls] ERROR: could not find valid 64-hex SHA-256 entry for ${ARCHIVE} in SHA256SUMS." >&2
    exit 1
    ;;
esac

ACTUAL_SHA="$(compute_sha256 "$TMP_DIR/$ARCHIVE")"
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  echo "[updatetls] ERROR: SHA-256 checksum mismatch for ${ARCHIVE}!" >&2
  echo "  expected: ${EXPECTED_SHA}" >&2
  echo "  actual:   ${ACTUAL_SHA}" >&2
  exit 1
fi
echo "[updatetls] SHA-256 verified (${ACTUAL_SHA}). Running local host audit..."

tar -xzf "$TMP_DIR/$ARCHIVE" -C "$TMP_DIR" updatetls
if [ -L "$TMP_DIR/updatetls" ] || [ ! -f "$TMP_DIR/updatetls" ]; then
  echo "[updatetls] ERROR: extracted binary is missing or is a symbolic link." >&2
  exit 1
fi
chmod 0755 "$TMP_DIR/updatetls"

"$TMP_DIR/updatetls" probe --overwrite "$@"

echo "[updatetls] Done. Open report.html directly or import report.json at https://updatetls.com/zh/audit/ (100% browser-local, zero upload)."
