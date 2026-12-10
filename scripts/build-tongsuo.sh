#!/usr/bin/env bash
# Build optional UpdateTLS binary with CGO/Tongsuo 8.5.0 (GB/T 38636 TLCP 1.1 dual-cert,
# IETF RFC 8998 TLS 1.3 ShangMi, and Tongsuo hybrid curveSM2MLKEM768).
# Default release binaries remain 100% pure-Go CGO_ENABLED=0 static ELFs.
#
# Usage:
#   ./scripts/build-tongsuo.sh [--install-tongsuo] [--test]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TONGSUO_VERSION="8.5.0"
TONGSUO_COMMIT="80cfbe3eb194a4d30da90742273c305ad4d096be"
TONGSUO_TARBALL_SHA256="00e30888f6c57b735cecc712002fc5325de1003b2c7fb62027337bdd9f52c645"
TONGSUO_PREFIX="${TONGSUO_PREFIX:-/opt/tongsuo}"
VERSION="${VERSION:-v2.10.0-tongsuo}"
COMMIT="${COMMIT:-$(git -C "$ROOT_DIR" rev-parse --short HEAD 2>/dev/null || echo dev)}"
OUT_BIN="${OUT_BIN:-$ROOT_DIR/bin/updatetls-tongsuo}"

INSTALL_TONGSUO=0
RUN_TESTS=0
for arg in "$@"; do
  case "$arg" in
    --install-tongsuo) INSTALL_TONGSUO=1 ;;
    --test)            RUN_TESTS=1 ;;
    -h|--help)
      echo "Usage: $0 [--install-tongsuo] [--test]"
      echo "Env: TONGSUO_PREFIX=/opt/tongsuo VERSION=v2.10.0-tongsuo OUT_BIN=./bin/updatetls-tongsuo"
      exit 0
      ;;
    *)
      echo "ERROR: unknown flag $arg" >&2
      exit 2
      ;;
  esac
done

if [[ "$INSTALL_TONGSUO" == "1" ]]; then
  echo "[1/3] Downloading & verifying Tongsuo ${TONGSUO_VERSION} (${TONGSUO_COMMIT})..."
  WORK_DIR="$(mktemp -d)"
  trap 'rm -rf "$WORK_DIR"' EXIT
  TARBALL="$WORK_DIR/Tongsuo-${TONGSUO_VERSION}.tar.gz"
  curl --http1.1 --retry 5 --retry-delay 3 --retry-all-errors -fsSL -o "$TARBALL" "https://github.com/Tongsuo-Project/Tongsuo/archive/${TONGSUO_COMMIT}.tar.gz"
  echo "${TONGSUO_TARBALL_SHA256}  ${TARBALL}" | sha256sum -c -
  tar -xzf "$TARBALL" -C "$WORK_DIR"
  (
    export LC_ALL=C
    cd "$WORK_DIR/Tongsuo-${TONGSUO_COMMIT}"
    ./config --prefix="$TONGSUO_PREFIX" --libdir=lib enable-ntls no-tests
    make -j"$(nproc)"
    make install_sw install_ssldirs
  )
fi

if [[ ! -f "$TONGSUO_PREFIX/include/openssl/ssl.h" ]]; then
  echo "ERROR: Tongsuo headers not found at $TONGSUO_PREFIX/include/openssl/ssl.h" >&2
  echo "Re-run with --install-tongsuo or set TONGSUO_PREFIX to an installed Tongsuo ${TONGSUO_VERSION} prefix." >&2
  exit 1
fi

LIB_DIR="$TONGSUO_PREFIX/lib"
if [[ -f "$TONGSUO_PREFIX/lib64/libssl.so.3" || -f "$TONGSUO_PREFIX/lib64/libssl.a" ]]; then
  LIB_DIR="$TONGSUO_PREFIX/lib64"
fi

export CGO_ENABLED=1
export CGO_CFLAGS="-I${TONGSUO_PREFIX}/include"
export CGO_LDFLAGS="-L${LIB_DIR} -Wl,-rpath,${LIB_DIR} -lssl -lcrypto"
export TONGSUO_PREFIX

if [[ "$RUN_TESTS" == "1" ]]; then
  echo "[2/3] Running CGO/Tongsuo live s_server + race test suite..."
  (
    cd "$ROOT_DIR/engine"
    REQUIRE_TONGSUO_LIVE=1 go test -tags tongsuo -race -count=1 -v ./pkg/tlcp/... ./pkg/probe/... -run 'TestTongsuoLive|TestHostAudit_LiveTongsuo|TestLoadCABundle|TestSanitizePeer|TestProbeTLCPWire'
  )
fi

echo "[3/3] Building CGO/Tongsuo binary: $OUT_BIN"
mkdir -p "$(dirname "$OUT_BIN")"
(
  cd "$ROOT_DIR/engine"
  go build -tags tongsuo -trimpath \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X github.com/updatetls/updatetls/engine/pkg/probe.EngineVersion=${VERSION}" \
    -o "$OUT_BIN" ./cmd/updatetls
)
echo "[OK] Built CGO/Tongsuo binary: $OUT_BIN"
"$OUT_BIN" version
if command -v readelf >/dev/null 2>&1; then
  readelf -d "$OUT_BIN" | grep -E "NEEDED|RUNPATH|RPATH" || true
fi
