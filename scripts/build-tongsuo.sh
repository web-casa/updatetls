#!/usr/bin/env bash
# Build optional UpdateTLS binary with CGO/Tongsuo NTLS (GB/T 38636 TLCP 1.1 full dual-cert handshake).
# Default release binaries remain 100% pure-Go CGO_ENABLED=0 static ELFs; this opt-in script
# produces `bin/updatetls-tongsuo` on Linux/openEuler/Kylin hosts where Tongsuo 8.4+ is installed at /opt/tongsuo.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TONGSUO_PREFIX="${TONGSUO_PREFIX:-/opt/tongsuo}"
VERSION="${VERSION:-v2.4.0-tongsuo}"
OUT_BIN="${OUT_BIN:-$ROOT_DIR/bin/updatetls-tongsuo}"

if [[ ! -f "$TONGSUO_PREFIX/include/openssl/ssl.h" ]]; then
  echo "ERROR: Tongsuo headers not found at $TONGSUO_PREFIX/include/openssl/ssl.h" >&2
  echo "Build Tongsuo 8.4+ first:" >&2
  echo "  git clone --depth=1 https://github.com/Tongsuo-Project/Tongsuo.git" >&2
  echo "  cd Tongsuo && ./config --prefix=$TONGSUO_PREFIX enable-ntls && make -j\$(nproc) && sudo make install" >&2
  exit 1
fi

export CGO_ENABLED=1
export CGO_CFLAGS="-I${TONGSUO_PREFIX}/include"
export CGO_LDFLAGS="-L${TONGSUO_PREFIX}/lib64 -L${TONGSUO_PREFIX}/lib -Wl,-rpath,${TONGSUO_PREFIX}/lib64:${TONGSUO_PREFIX}/lib -lssl -lcrypto"

mkdir -p "$(dirname "$OUT_BIN")"
(
  cd "$ROOT_DIR/engine"
  go build -tags tongsuo -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o "$OUT_BIN" ./cmd/updatetls
)
echo "[OK] Built CGO/Tongsuo NTLS binary: $OUT_BIN"
"$OUT_BIN" version
