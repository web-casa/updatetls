# UpdateTLS

100% free, MIT-licensed, zero-login **Cryptographic Readiness & Post-Quantum TLS Platform** powered by a unified **Go 1.27.5 (`CGO_ENABLED=0`) static single-binary engine** — live at [updatetls.com](https://updatetls.com/).

Designed for modern and legacy production servers across **7 release targets**: Linux (`amd64`, `arm64`, `loong64` — Rocky/Alma/RHEL 8–10, Ubuntu 20.04–26.04, Debian 11–13, Alpine, openEuler, Kylin, UOS), **macOS** (`arm64`, `amd64`), and **Windows / Windows Server 2016–2025** (`amd64`, `arm64`).

## Highlights (`v2.18.0`)

- **Single Static Binary (`CGO_ENABLED=0`)**: Zero glibc or host OpenSSL 3.5 dependencies (CI-verified `0 NEEDED` dynamic libraries and `GOAMD64=v1`).
- **8-Protocol Live Cryptographic Observation**:
  - **HTTPS / TLS 1.3** hybrid ML-KEM (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), pure `MLKEM1024`, classical fallback, ClientHello/HRR wire capture, dual-stack IPv4/IPv6, and UDP **HTTP/3 QUIC** (`quic-go`)
  - **Encrypted DNS & Mail**: **DoT** (`853/tcp`), **DoQ** (`853/udp`, RFC 9250), **SMTPS** (`465`), **SMTP STARTTLS** (`587`), **IMAPS** (`993`), **IMAP STARTTLS** (`143`), **POP3S** (`995`)
  - **Chrome 2027 P-256 CA & SC-081v3 Certificate Lifecycle**: Real `VerifiedChains` against embedded Chrome Root Store + RFC 6962 SCT ConstraintSet checks, plus CA/Browser Forum Ballot SC-081v3 (`200d → 100d → 47d`) RFC 5280 inclusive validity readiness
- **Offline Host, Container & Windows Audit (`0 Bytes Uploaded`)**:
  - Linux `/proc`, `dpkg`/`rpm`/`apk`, ELF `DT_NEEDED` & `debug/buildinfo`, `os.OpenRoot` traversal-safe config parsers (Nginx, OpenSSH, PostgreSQL, MySQL, Apache, Caddy, HAProxy), plus Windows Schannel registry & PE static inspection
  - Local loopback protocol verification (`https`, `ssh`, `postgres`, `mysql`, `starttls`), container tar image scanning (`updatetls image-scan`), and optional **Tongsuo 8.5.0** GM/T TLCP 1.1 & `curveSM2MLKEM768` CGO adapter
  - Emits `report.json`, **`cbom.cyclonedx.json` (CycloneDX 1.7 default, `--cbom-spec 1.6` compat)**, `report.sarif.json`, `report.md`, and zero-external-link `report.html`
  - Offline `updatetls diff` (`0` unchanged, `1` changed, `2` error, `3` incomparable), external CBOM import (Trivy / CBOMkit / cdxgen), and **9 read-only MCP tools** (`updatetls mcp`)
- **64-Entry Bilingual Knowledge Base & Tested Config Recipes**:
  - Machine-readable version ranges (`updatetls check-version`), 24 OS × 10 Services declarative recipe engine with syntax preflight & rollback, and plain-Markdown `.md` twins + `/llms.txt`

## Network & Privacy Boundaries

| Stage | Network Behavior | Data Uploaded |
| :--- | :--- | :--- |
| **Install (`probe.sh` or manual download)** | Connects to `github.com` / `updatetls.com` to fetch release archive & `SHA256SUMS` | None |
| **Offline Host Audit (`updatetls probe`)** | **Zero outbound network**; reads local OS/process/config files and optionally probes `127.0.0.1` / `[::1]` only | **0 bytes** |
| **Online Public Scan (`updatetls scan`)** | Connects directly to the user-specified public hostname (SSRF-guarded) | Target hostname only |
| **Browser Audit Workbench (`/audit/`, `/fleet/`, `/project/`)** | 100% browser-local parsing & IndexedDB storage; zero third-party analytics/fonts | **0 bytes** |

## Quick Install & Supply-Chain Verification (SLSA + SHA-256)

### Option A: Security-Audited Download & Verification (Before Transfer to Offline / Air-Gapped Hosts)

Run Steps 1–2 on a connected jump/build workstation, then copy the verified binary to your isolated host. Every GitHub Release includes `SHA256SUMS` and **GitHub SLSA Build Provenance Attestations** (`actions/attest-build-provenance@v2`):

```bash
VER="v2.18.0" # or latest: gh release view --repo web-casa/updatetls --json tagName -q .tagName
ARCH="$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/;s/loongarch64/loong64/')"

curl -fsSLO "https://github.com/web-casa/updatetls/releases/download/${VER}/updatetls_${VER}_linux_${ARCH}.tar.gz"
curl -fsSLO "https://github.com/web-casa/updatetls/releases/download/${VER}/SHA256SUMS"

# Step 1 (optional, requires GitHub CLI): verify SLSA build provenance against this repository
gh attestation verify "updatetls_${VER}_linux_${ARCH}.tar.gz" --repo web-casa/updatetls
gh attestation verify SHA256SUMS --repo web-casa/updatetls

# Step 2: verify SHA-256 digest before extracting
grep "updatetls_${VER}_linux_${ARCH}.tar.gz" SHA256SUMS | sha256sum -c -
tar -xzf "updatetls_${VER}_linux_${ARCH}.tar.gz" updatetls
./updatetls version
```

### Option B: One-Line Verified Runner (Linux / macOS)

```bash
curl -fsSL https://updatetls.com/probe.sh | sh
```

`probe.sh` always verifies `SHA256SUMS` before extracting and runs local discovery without modifying system configs.

## Usage

```bash
# 1. Host-local offline discovery + automatic loopback encrypted listener check (0 bytes uploaded)
./updatetls probe --out ./before-fix --redact

# 2. Explicit local loopback targets
./updatetls probe \
  --target 'https://127.0.0.1:443?sni=api.example.com' \
  --target 'ssh://127.0.0.1:22' \
  --target 'postgres://127.0.0.1:5432?mode=auto' \
  --out ./before-fix --redact

# 3. Re-run after applying tested config changes and diff offline
./updatetls probe --out ./after-fix --redact
./updatetls diff ./before-fix/report.json ./after-fix/report.json

# 4. Online public domain observation (pinned-IP SSRF guard + Chrome 2027 + SC-081v3 lifecycle)
./updatetls scan --host cloudflare.com
./updatetls scan --host dns.google --protocol doq

# 5. Start read-only local MCP server for AI agents
./updatetls mcp
```

## Build from Source

```bash
# Build all 7 cross-platform static release archives (Linux amd64/arm64/loong64, macOS arm64/amd64, Windows amd64/arm64)
VERSION=v2.18.0 ./scripts/build-release.sh

# Run Go test suite
cd engine && go vet ./... && go test -race ./...

# Run Astro 7 + Starlight bilingual web workbench locally
pnpm install
pnpm test:unit && pnpm check && pnpm build
```

## License

[MIT](./LICENSE)
