# UpdateTLS

100% free, open-source, zero-login Post-Quantum TLS observation workbench and **Go 1.27 (`CGO_ENABLED=0`) static single-binary offline Linux probe**.

Designed for both modern and legacy production Linux servers (**Rocky Linux 8 / glibc 2.28 / OpenSSL 1.1.1k**, **Ubuntu 20.04**, **Debian 11–13**, **Alpine**) plus **macOS (Apple Silicon & Intel)** for local `scan` and `diff`.

## Highlights

- **Single Static Binary (`CGO_ENABLED=0`)**: Zero glibc or host OpenSSL 3.5 dependencies (CI-verified `0 NEEDED` dynamic libraries and `GOAMD64=v1`).
- **Built-in Go 1.27 Post-Quantum Protocol Clients**:
  - **TLS 1.3 Hybrid ML-KEM** (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) + DER X.509 Chrome Mar 2027 P-256 CA path inspection
  - **RFC 4253 `SSH_MSG_KEXINIT`** wire probe (unauthenticated server advertisement, zero auth attempts, pseudo-algorithm separation)
  - **PostgreSQL TLS** (`SSLRequest` + PG 17+ Direct TLS ALPN `postgresql`, zero credentials sent)
- **Host-Local Offline Discovery & Safe Persistence**:
  - Bounded Linux `/proc/net/tcp*`, `/proc/<pid>/fd`, `/proc/<pid>/maps` (including `(deleted)` library detection), `debug/buildinfo` & ELF `DT_NEEDED`
  - `os.OpenRoot` traversal-safe config parsers for Nginx, OpenSSH (`sshd_config` first-match-wins), and PostgreSQL (`postgresql.conf` + `postgresql.auto.conf`)
  - Refuses overwrite by default (`--overwrite` required), `0600` atomic temp-file + rename, full `--redact` before persistence
  - Emits `report.json`, `cbom.cyclonedx.json` (CycloneDX 1.6), `report.md`, and zero-external-link `report.html` (`@media print` ready)
  - Offline `updatetls diff` with deterministic exit codes (`0` unchanged, `1` changed, `2` error, `3` incomparable)

## Quick Install & Verification (Linux)

```bash
VER="v2.0.0" # replace with latest tag from https://github.com/web-casa/updatetls/releases
ARCH="$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')"

curl -fsSLO "https://github.com/web-casa/updatetls/releases/download/${VER}/updatetls_${VER}_linux_${ARCH}.tar.gz"
curl -fsSLO "https://github.com/web-casa/updatetls/releases/download/${VER}/SHA256SUMS"
grep "updatetls_${VER}_linux_${ARCH}.tar.gz" SHA256SUMS | sha256sum -c -
tar -xzf "updatetls_${VER}_linux_${ARCH}.tar.gz" updatetls
./updatetls version
```

## Usage

```bash
# 1. Host-local offline discovery + explicit loopback protocol observation (0 bytes uploaded)
./updatetls probe \
  --target 'https://127.0.0.1:443?sni=api.example.com' \
  --target 'ssh://127.0.0.1:22' \
  --target 'postgres://127.0.0.1:5432?mode=auto' \
  --out ./before-fix --redact

# 2. Re-run after applying tested config changes and diff offline
./updatetls probe --target 'https://127.0.0.1:443?sni=api.example.com' --out ./after-fix --redact
./updatetls diff ./before-fix/report.json ./after-fix/report.json

# 3. Online public domain observation (pinned-IP SSRF guard + ClientHello/HRR tap + Chrome 2027 CA check)
./updatetls scan --host cloudflare.com
```

## Build from Source

```bash
# Build all 4 static release archives + SHA256SUMS
VERSION=v2.0.0 ./scripts/build-release.sh

# Run Astro 7 bilingual web workbench locally
pnpm install
pnpm check && pnpm build
```

## License

[MIT](./LICENSE)
