<p align="right">
  <strong>English</strong> · <a href="./README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="https://updatetls.com/en/">
    <img src="./assets/readme/en/screenshot-home.png" width="100%" alt="UpdateTLS v2.19.0 live web workbench: enter any domain to verify post-quantum ML-KEM, Chrome 2027 CA distrust risk, and 100-day SC-081v3 certificate readiness across 8 protocols.">
  </a>
</p>

<p align="center">
  <a href="https://updatetls.com/"><strong>Live Scanner</strong></a> ·
  <a href="https://updatetls.com/en/observatory/"><strong>1,500-Site Observatory</strong></a> ·
  <a href="https://updatetls.com/en/reports/2026-12-14/"><strong>2026-12-14 Report</strong></a> ·
  <a href="https://updatetls.com/reports/pqc-report-2026-12-14.pdf"><strong>PDF Edition</strong></a> ·
  <a href="https://updatetls.com/en/docs/"><strong>Docs &amp; KB</strong></a>
</p>

---

**UpdateTLS** (`v2.19.0`, MIT) is a 100% free, zero-login **Post-Quantum TLS & Cryptographic Readiness Platform** powered by a single static **Go 1.27.5 (`CGO_ENABLED=0`)** binary. Check live endpoints across **8 protocols**, audit Linux / macOS / Windows / container hosts offline with **0 bytes uploaded**, and generate tested upgrade recipes before the **March 15, 2027** 100-day certificate ceiling.

## 30-Second Quick Start

Run a read-only local host & container audit (SHA-256 verified, zero system changes, **0 bytes uploaded**):

```bash
curl -fsSL https://updatetls.com/probe.sh | sh
```

Or scan any public domain right from your terminal or browser at **[updatetls.com](https://updatetls.com/)**:

```bash
./updatetls scan --host cloudflare.com
./updatetls scan --host dns.google --protocol doq
./updatetls probe --out ./before-fix --redact
./updatetls diff ./before-fix/report.json ./after-fix/report.json
```

---

## Empirical Proof: 1,500-Site Global & China Observatory

<p align="center">
  <a href="https://updatetls.com/en/observatory/">
    <img src="./assets/readme/en/screenshot-observatory.png" width="100%" alt="UpdateTLS Global & China TLS / PQC Observatory: side-by-side comparison of Global Tranco Top 1,000 and China Curated 500 across ML-KEM, Chrome 2027, SC-081v3, HTTP/3, and TLCP 1.1.">
  </a>
</p>

<p align="center">
  <a href="https://updatetls.com/en/reports/2026-12-14/">
    <img src="./assets/readme/en/screenshot-report.png" width="100%" alt="UpdateTLS 2026-12-14 Test Edition shareable PQC empirical report with executive KPI cards, bi-weekly tracking schedule through 2027-03-15, and PDF download.">
  </a>
</p>

Every observation is reproducible from open JSON/CSV datasets and browsable across all 1,500 records (paginated 30 / 60 / 120 / 200 per page):

- **Shareable Web Report (2026-12-14 Test Edition)**: [updatetls.com/en/reports/2026-12-14/](https://updatetls.com/en/reports/2026-12-14/)
- **Full Paginated Directory**: [Global Top 1,000](https://updatetls.com/en/observatory/) · [China Curated 500 (Direct + TLCP 1.1)](https://updatetls.com/en/observatory/?dataset=cn)
- **Editorial Report (Web / A4 / PDF)**: [HTML Edition](https://updatetls.com/reports/pqc-report-2026-12-14.html) · [PDF Download](https://updatetls.com/reports/pqc-report-2026-12-14.pdf)
- **Bi-Weekly Tracking Schedule**: `2026-12-14` → `2026-12-31` → `2027-01-15` → `2027-01-31` → `2027-02-15` → `2027-03-01` → `2027-03-15`

---

## Architecture & Privacy Boundaries

<p align="center">
  <img src="./assets/readme/en/architecture-privacy.svg" width="100%" alt="UpdateTLS single static Go binary architecture across Offline Host Probe (0 bytes uploaded), SSRF-guarded 8-Protocol Scanner, and 9 read-only MCP tools.">
</p>

| Stage | Network Behavior | Data Uploaded |
| :--- | :--- | :--- |
| **Install (`probe.sh` or manual download)** | Fetches release archive & `SHA256SUMS` from `github.com` / `updatetls.com` | None |
| **Offline Host Audit (`updatetls probe`)** | **Zero outbound network**; reads local OS/process/config files and optional `127.0.0.1` / `[::1]` loopback only | **0 bytes** |
| **Online Public Scan (`updatetls scan`)** | Connects directly to the specified public hostname (pinned-IP SSRF-guarded) | Target hostname only |
| **Browser Audit Workbench (`/audit/`, `/fleet/`)** | 100% browser-local parsing & IndexedDB storage; zero third-party analytics/fonts | **0 bytes** |

---

## Core Capabilities (`v2.19.0`)

| Area | What It Verifies & Produces |
| :--- | :--- |
| **8-Protocol Live Scan** | **HTTPS / TLS 1.3** hybrid ML-KEM (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), pure `MLKEM1024`, ClientHello/HRR wire capture, dual-stack IPv4/IPv6, **HTTP/3 QUIC**, **DoT** (`853/tcp`), **DoQ** (`853/udp`), **SMTPS** (`465`), **SMTP/IMAP STARTTLS** (`587`/`143`), **IMAPS** (`993`), **POP3S** (`995`) |
| **Chrome 2027 & SC-081v3** | Real `VerifiedChains` against embedded Chrome Root Store + RFC 6962 SCT checks, plus CA/Browser Forum Ballot SC-081v3 (`200d → 100d → 47d`) RFC 5280 inclusive validity readiness |
| **Offline Host, Container & Windows Audit** | Linux `/proc`, `dpkg`/`rpm`/`apk`, ELF `DT_NEEDED`, `os.OpenRoot` config parsers (Nginx, OpenSSH, PostgreSQL, MySQL, Apache, Caddy, HAProxy), Windows Schannel registry & PE inspection, OCI tar image scanning (`updatetls image-scan`), optional **Tongsuo 8.5.0** GM/T TLCP 1.1 adapter |
| **Standards-Compliant Reports & Diff** | Emits `report.json`, **`cbom.cyclonedx.json` (CycloneDX 1.7 default, `--cbom-spec 1.6` compat)**, `report.sarif.json`, `report.md`, and zero-external-link `report.html`; offline `updatetls diff` (`0` unchanged, `1` changed, `2` error, `3` incomparable) + Trivy / CBOMkit / cdxgen CBOM import |
| **Knowledge Base, Recipes & MCP** | 64-entry bilingual KB (`updatetls check-version`), 24 OS × 10 Services tested recipe engine with preflight & rollback, **9 read-only MCP tools** (`updatetls mcp`), plain-Markdown `.md` twins & `/llms.txt` |

**7 Static Release Targets (`CGO_ENABLED=0`, CI-verified `0 NEEDED`, `GOAMD64=v1`)**: Linux (`amd64`, `arm64`, `loong64` — Rocky/Alma/RHEL 8–10, Ubuntu 20.04–26.04, Debian 11–13, Alpine, openEuler, Kylin, UOS), macOS (`arm64`, `amd64`), and Windows 10 / 11 / Windows Server 2016–2025 (`amd64`, `arm64`, NT `10.0+`). Legacy NT `6.x` systems (**Windows 7 / 8 / 8.1 / Windows Server 2008 R2 / 2012 / 2012 R2**) are not supported by the Go 1.27 static binary (`MajorSubsystemVersion=10.0`); evaluate those hosts remotely via `updatetls scan`.

---

## Supply-Chain Verification (SLSA + SHA-256)

Every GitHub Release ships with `SHA256SUMS` and **GitHub SLSA Build Provenance Attestations** (`actions/attest-build-provenance@v2`). Verify on a connected jump host before transferring to air-gapped servers:

```bash
VER="v2.19.0"
ARCH="$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/;s/loongarch64/loong64/')"

curl -fsSLO "https://github.com/web-casa/updatetls/releases/download/${VER}/updatetls_${VER}_linux_${ARCH}.tar.gz"
curl -fsSLO "https://github.com/web-casa/updatetls/releases/download/${VER}/SHA256SUMS"

# Step 1 (optional, requires GitHub CLI): verify SLSA build provenance
gh attestation verify "updatetls_${VER}_linux_${ARCH}.tar.gz" --repo web-casa/updatetls
gh attestation verify SHA256SUMS --repo web-casa/updatetls

# Step 2: verify SHA-256 digest before extracting
grep "updatetls_${VER}_linux_${ARCH}.tar.gz" SHA256SUMS | sha256sum -c -
tar -xzf "updatetls_${VER}_linux_${ARCH}.tar.gz" updatetls
./updatetls version
```

---

## CLI Examples & Build from Source

```bash
# Explicit local loopback protocol verification
./updatetls probe \
  --target 'https://127.0.0.1:443?sni=api.example.com' \
  --target 'ssh://127.0.0.1:22' \
  --target 'postgres://127.0.0.1:5432?mode=auto' \
  --out ./before-fix --redact

# Start read-only local MCP server for AI agents
./updatetls mcp
```

<details>
<summary><strong>Build from Source (Go Engine + Astro 7 / Starlight Web Workbench)</strong></summary>

```bash
# Build all 7 cross-platform static release archives
VERSION=v2.19.0 ./scripts/build-release.sh

# Run Go test suite
cd engine && go vet ./... && go test -race ./...

# Run Astro 7 + Starlight bilingual web workbench locally
pnpm install
pnpm test:unit && pnpm check && pnpm build
```

</details>

## License

[MIT](./LICENSE)
