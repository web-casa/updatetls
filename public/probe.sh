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

VER="${UPDATETLS_VERSION:-v2.19.0}"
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
        curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 2 --connect-timeout 10 --max-time 120 --max-filesize 104857600 -o "$dest" -- "$url"
        ;;
      *)
        curl -fsSL --max-time 30 -o "$dest" -- "$url"
        ;;
    esac
  elif command -v wget >/dev/null 2>&1; then
    case "$url" in
      https://*)
        if wget --version 2>&1 | grep -qi "GNU Wget"; then
          wget -q --https-only --secure-protocol=TLSv1_2 --max-redirect=5 -T 30 -O "$dest" -- "$url"
        else
          # BusyBox wget lacks --https-only/--secure-protocol; fail closed on non-HTTPS and warn if redirect safety is limited
          echo "[updatetls] WARN: BusyBox wget detected (lacks --https-only); install curl or GNU wget for strict TLS/redirect enforcement." >&2
          wget -q -T 30 -O "$dest" "$url"
        fi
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

if [ -n "${UPDATETLS_TMPDIR:-}" ]; then
  mkdir -p "$UPDATETLS_TMPDIR"
  TMP_DIR="$(TMPDIR="$UPDATETLS_TMPDIR" mktemp -d 2>/dev/null || mktemp -d "${UPDATETLS_TMPDIR%/}/updatetls.XXXXXX")"
else
  TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t updatetls)"
fi
if [ -z "$TMP_DIR" ] || [ ! -d "$TMP_DIR" ]; then
  echo "[updatetls] ERROR: failed to create secure temporary directory via mktemp." >&2
  exit 1
fi
cleanup() {
  if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}
on_signal() {
  sig="$1"
  cleanup
  trap - EXIT "$sig"
  kill -s "$sig" "$$"
}
trap cleanup EXIT
trap 'on_signal INT' INT
trap 'on_signal TERM' TERM
trap 'on_signal HUP' HUP

OUT_DIR="./updatetls-report"
LANG_ARG="auto"
EXPECT_OUT=0
EXPECT_LANG=0
for arg in "$@"; do
  if [ "$EXPECT_OUT" -eq 1 ]; then
    OUT_DIR="$arg"
    EXPECT_OUT=0
    continue
  fi
  if [ "$EXPECT_LANG" -eq 1 ]; then
    LANG_ARG="$arg"
    EXPECT_LANG=0
    continue
  fi
  case "$arg" in
    --)
      break
      ;;
    --out|-out)
      EXPECT_OUT=1
      ;;
    --out=*)
      OUT_DIR="${arg#--out=}"
      ;;
    -out=*)
      OUT_DIR="${arg#-out=}"
      ;;
    --lang|-lang)
      EXPECT_LANG=1
      ;;
    --lang=*)
      LANG_ARG="${arg#--lang=}"
      ;;
    -lang=*)
      LANG_ARG="${arg#-lang=}"
      ;;
  esac
done

IS_ZH=0
case "$LANG_ARG" in
  zh|zh-*|zh_*|ZH|ZH-*|ZH_*)
    IS_ZH=1
    ;;
  ""|auto|AUTO)
    ENV_LOCALE="${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}"
    case "$ENV_LOCALE" in
      zh*|ZH*) IS_ZH=1 ;;
    esac
    ;;
esac

if [ "$IS_ZH" -eq 1 ]; then
  echo "[updatetls] 正在下载静态探针 ${VER} (${OS}/${ARCH})..."
else
  echo "[updatetls] Downloading static probe ${VER} (${OS}/${ARCH})..."
fi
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
if [ "$IS_ZH" -eq 1 ]; then
  echo "[updatetls] SHA-256 校验通过 (${ACTUAL_SHA})，正在执行本地离线体检..."
else
  echo "[updatetls] SHA-256 verified (${ACTUAL_SHA}). Running local host audit..."
fi

tar -xzf "$TMP_DIR/$ARCHIVE" -C "$TMP_DIR" updatetls
if [ -L "$TMP_DIR/updatetls" ] || [ ! -f "$TMP_DIR/updatetls" ]; then
  echo "[updatetls] ERROR: extracted binary is missing or is a symbolic link." >&2
  exit 1
fi
chmod 0755 "$TMP_DIR/updatetls"

if ! "$TMP_DIR/updatetls" version >/dev/null 2>&1; then
  if [ "$IS_ZH" -eq 1 ]; then
    echo "[updatetls] ERROR: 无法执行 ${TMP_DIR}/updatetls（常见原因：/tmp 挂载了 noexec）。请改用：UPDATETLS_TMPDIR=\$HOME/.cache/updatetls curl -fsSL https://updatetls.com/probe.sh | sh" >&2
  else
    echo "[updatetls] ERROR: unable to execute ${TMP_DIR}/updatetls (common cause: /tmp mounted noexec). Retry with: UPDATETLS_TMPDIR=\$HOME/.cache/updatetls curl -fsSL https://updatetls.com/probe.sh | sh" >&2
  fi
  exit 126
fi

"$TMP_DIR/updatetls" probe --overwrite "$@"

if [ -z "$OUT_DIR" ]; then
  if [ "$IS_ZH" -eq 1 ]; then
    echo "[updatetls] 完成。已禁用落盘（--out \"\"），结果仅输出到标准输出。"
  else
    echo "[updatetls] Done. Artifacts disabled (--out \"\"); output printed to stdout only."
  fi
else
  OUT_DIR="${OUT_DIR%/}"
  [ -z "$OUT_DIR" ] && OUT_DIR="/"
  if [ "$IS_ZH" -eq 1 ]; then
    echo "[updatetls] 完成！可直接打开 ${OUT_DIR}/report.html，或前往 https://updatetls.com/zh/audit/ 本地导入 ${OUT_DIR}/report.json（100% 浏览器本地解析，零上传）。"
  else
    echo "[updatetls] Done. Open ${OUT_DIR}/report.html directly or import ${OUT_DIR}/report.json at https://updatetls.com/en/audit/ (100% browser-local, zero upload)."
  fi
fi
