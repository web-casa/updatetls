#!/usr/bin/env bash
# Refresh the embedded Chrome Root Store trust_anchors PEM snapshot from Chromium main.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_PEM="${ROOT_DIR}/engine/pkg/probe/chromeroots/chrome_root_store.pem"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Fetching official Chrome Root Store trust_anchors from Chromium..."
curl -fsSL "https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/root_store.certs?format=TEXT" \
  | base64 -d > "${TMP_DIR}/chrome_root_store.pem"
curl -fsSL "https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/root_store.textproto?format=TEXT" \
  | base64 -d > "${TMP_DIR}/root_store.textproto"

VER_MAJOR="$(awk '/^version_major:/{print $2; exit}' "${TMP_DIR}/root_store.textproto")"
CERT_COUNT="$(grep -c "BEGIN CERTIFICATE" "${TMP_DIR}/chrome_root_store.pem")"
TODAY="$(date -u +%Y-%m-%d)"

if [ "${CERT_COUNT}" -lt 50 ]; then
  echo "ERROR: unexpectedly low root count (${CERT_COUNT}); aborting." >&2
  exit 1
fi

mv "${TMP_DIR}/chrome_root_store.pem" "${OUT_PEM}"
echo "Updated ${OUT_PEM}: version_major=${VER_MAJOR}, roots=${CERT_COUNT}, date=${TODAY}"
echo "Remember to update StoreVersion (chrome-root-store-v${VER_MAJOR}) and StoreSnapshotDate (${TODAY}) in engine/pkg/probe/chromeroots/roots.go."
