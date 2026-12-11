#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${VERSION:-v2.0.0-dev}"
if ! [[ "$VERSION" =~ ^([a-zA-Z0-9][a-zA-Z0-9._+-]{0,63})$ ]]; then
  echo "ERROR: Unsafe VERSION value: $VERSION" >&2
  exit 1
fi
COMMIT="${COMMIT:-$(git -C "$ROOT_DIR" rev-parse --short HEAD 2>/dev/null || echo "dev")}"
BUILD_DATE="${BUILD_DATE:-$(date -u +"%Y-%m-%dT%H:%M:%SZ")}"
OUT_DIR="${OUT_DIR:-$ROOT_DIR/dist-release}"

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

LDFLAGS="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildDate=${BUILD_DATE}"

# 7-platform pure-Go static build matrix (includes linux/loong64 and windows/amd64+arm64)
TARGETS=(
  "linux/amd64"
  "linux/arm64"
  "linux/loong64"
  "darwin/amd64"
  "darwin/arm64"
  "windows/amd64"
  "windows/arm64"
)

echo "Building UpdateTLS ${VERSION} (commit=${COMMIT}, date=${BUILD_DATE})"

for target in "${TARGETS[@]}"; do
  GOOS="${target%/*}"
  GOARCH="${target#*/}"
  STAGE="$OUT_DIR/stage-${GOOS}-${GOARCH}"
  BIN_NAME="updatetls"
  if [ "$GOOS" = "windows" ]; then
    BIN_NAME="updatetls.exe"
  fi
  BIN_PATH="$STAGE/$BIN_NAME"
  ARCHIVE="updatetls_${VERSION}_${GOOS}_${GOARCH}.tar.gz"

  mkdir -p "$STAGE"
  echo "  -> ${GOOS}/${GOARCH}"

  if [ "$GOOS" = "linux" ] && [ "$GOARCH" = "amd64" ]; then
    (cd "$ROOT_DIR/engine" && CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" GOAMD64=v1 \
      go build -trimpath -ldflags="$LDFLAGS" -o "$BIN_PATH" ./cmd/updatetls)
  else
    (cd "$ROOT_DIR/engine" && CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" \
      go build -trimpath -ldflags="$LDFLAGS" -o "$BIN_PATH" ./cmd/updatetls)
  fi

  # Mandatory static ELF + Machine architecture hard gate on Linux binaries (Codex P2-15)
  if [ "$GOOS" = "linux" ]; then
    if ! command -v readelf >/dev/null 2>&1; then
      if [ "${CI:-}" = "true" ] || [ "$(uname -s)" = "Linux" ]; then
        echo "ERROR: readelf is required on Linux/CI to verify static ELF & machine architecture!" >&2
        exit 1
      fi
      echo "     [WARN] readelf unavailable on non-Linux host; skipping ELF header verification"
    else
      if readelf -d "$BIN_PATH" 2>/dev/null | grep -q "NEEDED"; then
        echo "ERROR: ${GOOS}/${GOARCH} binary has dynamic NEEDED dependencies!" >&2
        readelf -d "$BIN_PATH" >&2
        exit 1
      fi
      if readelf -l "$BIN_PATH" 2>/dev/null | grep -q "INTERP"; then
        echo "ERROR: ${GOOS}/${GOARCH} binary is dynamically linked (PT_INTERP present)!" >&2
        readelf -l "$BIN_PATH" >&2
        exit 1
      fi
      expected_machine=""
      case "$GOARCH" in
        amd64)   expected_machine="Advanced Micro Devices X86-64" ;;
        arm64)   expected_machine="AArch64" ;;
        loong64) expected_machine="LoongArch" ;;
      esac
      actual_machine="$(readelf -h "$BIN_PATH" | awk -F: '/Machine:/{gsub(/^[ \t]+|[ \t]+$/, "", $2); print $2}')"
      if [ -n "$expected_machine" ] && [ "$actual_machine" != "$expected_machine" ]; then
        echo "ERROR: ${GOOS}/${GOARCH} ELF Machine mismatch: got '${actual_machine}', want '${expected_machine}'" >&2
        exit 1
      fi
      echo "     [OK] static ELF verified (Machine=${actual_machine}, 0 NEEDED, 0 PT_INTERP)"
    fi
  fi

  cp "$ROOT_DIR/LICENSE" "$STAGE/LICENSE"
  cp "$ROOT_DIR/README.md" "$STAGE/README.md"
  if [ "$GOOS" = "windows" ]; then
    ZIP_ARCHIVE="updatetls_${VERSION}_${GOOS}_${GOARCH}.zip"
    (cd "$STAGE" && zip -q "$OUT_DIR/$ZIP_ARCHIVE" "$BIN_NAME" LICENSE README.md)
    cp "$OUT_DIR/$ZIP_ARCHIVE" "$OUT_DIR/updatetls_${GOOS}_${GOARCH}.zip"
  else
    tar -C "$STAGE" -czf "$OUT_DIR/$ARCHIVE" "$BIN_NAME" LICENSE README.md
  fi
  rm -rf "$STAGE"
done

# Deterministic SHA256SUMS
(
  cd "$OUT_DIR"
  if command -v sha256sum >/dev/null 2>&1; then
    LC_ALL=C sha256sum updatetls_*.tar.gz updatetls_*.zip > SHA256SUMS
  else
    LC_ALL=C shasum -a 256 updatetls_*.tar.gz updatetls_*.zip > SHA256SUMS
  fi
)

echo "Release artifacts ready in $OUT_DIR:"
ls -lh "$OUT_DIR"
cat "$OUT_DIR/SHA256SUMS"
