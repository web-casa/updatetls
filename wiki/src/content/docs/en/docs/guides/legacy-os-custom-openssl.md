---
id: legacy-os-custom-openssl
kind: guide
status: published
topic: guides
title: "Post-Quantum TLS on Legacy Linux: Isolated Repos & Builds"
description: Playbook for AlmaLinux/Rocky/RHEL 8–9, Debian 11–12 & Ubuntu 20.04–24.04 using ABI-isolated repos and static OpenSSL 3.5, AWS-LC, or BoringSSL builds.
summary: Enable hybrid X25519MLKEM768 on legacy LTS Linux distributions without upgrading the host OS or overwriting system OpenSSL 1.1.1 / 3.0 libraries—either via ABI-isolated RPM/DEB repositories or by statically embedding OpenSSL 3.5.6+, AWS-LC, or Google BoringSSL under isolated prefixes (/opt/nginx-pqc, /opt/httpd-pqc, /opt/haproxy-pqc).
evidence: live_tested
aliases:
  - legacy-os-custom-openssl
  - custom-openssl-nginx
  - el8-pqc-build
  - nginx-with-openssl
  - nginx-boringssl
  - nginx-aws-lc
lastReviewed: 2026-12-11
translatedFrom: 2026-12-11
upstreamCheckedAt: 2026-12-11
reviewEvery: 180
relations:
  - type: prerequisite
    target: openssl-3-5
  - type: related
    target: boringssl
  - type: related
    target: aws-lc
  - type: related
    target: nginx
  - type: related
    target: apache-httpd
  - type: related
    target: haproxy
  - type: related
    target: almalinux-8
  - type: related
    target: rocky-linux-8
  - type: related
    target: debian-12
  - type: related
    target: ubuntu-24-04
sources:
  - src-nginx-custom-openssl
  - src-apache-mod-ssl-build
  - src-codeit-repo
  - src-getpagespeed-repo
  - src-haproxy-perf-repo
  - src-aws-lc-releases
  - src-boringssl
  - src-nginx-build-cli
  - src-centminmod
  - src-nfpm
  - src-oqs-provider
  - src-angie-webserver
---

## Quick Decision Matrix: Pick Your Path in 10 Seconds

| Your OS & Service | Lowest-Risk Production Path | Jump to Action |
|---|---|---|
| **Ubuntu 22.04 / 24.04 or Debian 12 + Nginx** | Front public HTTPS with Caddy 2.10+ (Go 1.24+) or compile `/opt/nginx-pqc` statically against OpenSSL 3.5.6 | [Generate Caddy/Nginx Config](/en/generator/) · [[nginx-pqc-troubleshooting]] |
| **AlmaLinux / Rocky / RHEL 8–9 + HAProxy** | Install HAProxy's official `haproxy-awslc` package (bundled AWS-LC, zero system `libssl` conflict) | See *ABI-Isolated Repos* below |
| **AlmaLinux / Rocky / RHEL 8–9 + Nginx / Apache** | Use CodeIT / GetPageSpeed isolated repo or static `/opt/nginx-pqc` OpenSSL 3.5.6 build | [Audit Host First](/en/audit/) |
| **Any Legacy OS behind Cloudflare / CDN** | Remember: CDN edge PQC does not upgrade your origin; audit origin separately with `updatetls probe` | [Offline CLI Workbench](/en/audit/) |

:::claim{level=live_tested source=src-nginx-custom-openssl}
**Verified live on `ovh-pve` (2026-12-12, Debian 12 stock OpenSSL `3.0.22`):** Compiling `nginx/1.28.0` under `/opt/nginx-pqc` with `--with-openssl=/usr/local/src/pqc-nginx/openssl-3.5.5` passed all four isolation checks: (1) `nginx -V` reports `built with OpenSSL 3.5.5`, (2) `ldd /opt/nginx-pqc/sbin/nginx` shows **zero** `libssl`/`libcrypto` dynamic dependencies, (3) `/proc/<worker-pid>/maps` confirms **zero** system `libssl.so.3` mapped in worker memory, and (4) live TLS 1.3 handshake negotiated `X25519MLKEM768` at **0.67 ms P50** (matching native Debian 13; see [Benchmarks](/en/benchmarks/)).
:::

---

## Why Legacy LTS Linux Servers Require ABI-Isolated Repos or Static Prefix Builds

Large production fleets continue to run supported LTS distributions whose base system libraries predate NIST FIPS 203 (`ML-KEM`), including [[almalinux-8]], [[rocky-linux-8]], [[rhel-8]], [[debian-11]], and [[ubuntu-20-04]] (shipping OpenSSL `1.1.1`, with EL8 supported until May 2029), as well as [[debian-12]], [[ubuntu-22-04]], [[ubuntu-24-04]], and RHEL/Rocky/Alma 9.0–9.6 (shipping OpenSSL `3.0.x`, or `3.2.x` in EL 9.5–9.6, without default upstream ML-KEM).

Negotiating the TLS 1.3 hybrid post-quantum key exchange group **`X25519MLKEM768`** requires a modern cryptographic stack such as **[[openssl-3-5]] (3.5+ / 4.0+)**, **[[aws-lc]]**, or **[[boringssl]]**.

:::claim{level=observation source=src-nginx-custom-openssl,src-apache-mod-ssl-build}
Two non-negotiable production safety boundaries apply on every legacy Linux host:
1. **Never overwrite `/usr/lib*/libssl.so*` or mix newer distro suites** (such as pinning Debian `trixie` packages onto Debian 12 to force-upgrade `libssl3`): core host daemons (`sshd`, `sudo`, `dnf`/`apt`, `systemd`, `python3`) depend on the host OS's exact OpenSSL ABI.
2. **Never overwrite package-manager-owned binaries like `/usr/sbin/nginx` in place** during source builds: routine `dnf/apt upgrade` runs will silently overwrite your binary back to the distro's classical build. Always install custom builds under **`/opt/<service>-pqc`** (or package them cleanly via `nfpm`).
:::

---

## The "False Upgrade" Trap: Why Popular Upstream Repos Still Fail `X25519MLKEM768`

A frequent operational pitfall is adding a well-known upstream web server repository on a legacy OS, upgrading Nginx, Apache, or HAProxy to the latest version, and discovering that `X25519MLKEM768` still fails syntax validation. Whether ML-KEM works depends entirely on **which TLS library the package links against**:

| Repository / Approach | Web / Proxy Version | Underlying TLS Linkage | Supports `X25519MLKEM768` on Legacy OS? | Root Cause |
| --- | --- | --- | --- | --- |
| **`nginx.org/packages/mainline`** (Official F5 repo) | Latest Nginx | **Dynamically links host OS `libssl`** | ❌ **No** | Still links OpenSSL `1.1.1k` on EL8 and `3.0.13` on Ubuntu 24.04 |
| **`packages.sury.org` / `ppa:ondrej`** (`nginx-mainline` / `apache2`) | Latest Nginx / Apache2 | **Dynamically links host OS `libssl3`** | ❌ **No** | Standard Debian 12 / Ubuntu 22.04–24.04 packages link stock OpenSSL 3.0 |
| **`haproxy.debian.net` / `ppa:vbernat`** | Latest HAProxy 3.2+ | **Dynamically links host OS `libssl`** | ❌ **No** | Follows Debian shared-library policy; use **HAProxy Official `haproxy-awslc`** below instead |
| **`repo.angie.software`** (Stock Angie binary repo) | Latest Angie | **Dynamically links host OS `libssl`** | ❌ **No** | Must be compiled from source with `--with-openssl` on pre-OpenSSL-3.5 distros |
| **2022–2024 `quictls/openssl` or `oqs-provider` guides** | Custom build | Archived OpenSSL 1.1.1/3.1 fork or shim | ⚠️ **Obsolete** | `quictls` archived after OpenSSL 3.5 shipped native QUIC and lacks standard FIPS 203 ML-KEM; `oqs-provider` yields to native OpenSSL ≥ 3.5 |

---

## Zero-Compile Shortcuts: Recommended RPM & DEB Repositories with Bundled PQC Stacks

If you prefer installing pre-built `.rpm` or `.deb` packages via `dnf` / `apt` rather than maintaining a C/C++ build pipeline, four verified **ABI-isolated repository tracks** unlock `X25519MLKEM768` without touching your base OS's system OpenSSL:

| Repository | Supported Legacy Distros | Packages & Isolated Library Names | Bundled Crypto Stack | Licensing & Supply-Chain Notes |
| --- | --- | --- | --- | --- |
| **HAProxy Official Performance Repo** (`haproxy.com`) | • DEB: Ubuntu 22.04 / 24.04, Debian 12<br>• RPM: RHEL / Alma / Rocky / Oracle 9 (`el9`) | `haproxy-awslc`, `awslc-libs` (RPM), `libssl-awslc` (DEB) | **Links official isolated [[aws-lc]] runtime** (`USE_OPENSSL_AWSLC=1`) | **Official free community repo (Top pick for HAProxy)**; note: EL8, Ubuntu 20.04 & Debian 11 require source build below |
| **CodeIT Signed Repo** (`repo.codeit.guru`) | • Free public: EL 8–10, Ubuntu 22.04 / 24.04, Debian 12<br>• Donor IP whitelist: Ubuntu 20.04, Debian 11, CentOS 7 | `nginx`, `httpd` / `apache2`, `openssl-quic-libs` (RPM), `libssl-quic*` (DEB) | **Side-by-side isolated OpenSSL 4.0+** (never replaces system OpenSSL) | Free signed access for active LTS distros; EOL distros (20.04 / Debian 11) require donor server-IP allowlisting (otherwise HTTP 403) |
| **GetPageSpeed ABI-Isolated Repo** (`extras.getpagespeed.com`) | • RPM: EL7–EL10<br>• DEB: Ubuntu 20.04–24.04, Debian 12 | `openssl35`, `nginx` & dynamic modules | **Directory-isolated OpenSSL 3.5** (e.g., `/usr/lib64/openssl35/`) | **Commercial subscription repo**; convenient when many dynamic Nginx modules are required |
| **Official Self-Contained Gateway Repos** | All EL8–10, Debian 11–13, Ubuntu 20.04–24.04 | [[envoy]], [[openlitespeed]], [[caddy]] | Envoy & OLS statically embed **[[boringssl]]**; Caddy is static **Go 1.24+** | Free official upstream repos; 100% decoupled from host OpenSSL & glibc |

### 1. HAProxy Official `haproxy-awslc` Performance Packages (Debian 12 / Ubuntu 22.04–24.04 / EL9)

:::claim{level=official source=src-haproxy-perf-repo}
HAProxy Technologies publishes official community `haproxy-awslc` packages linked against a parallel isolated **[[aws-lc]]** runtime (`awslc-libs` / `libssl-awslc`), delivering native `X25519MLKEM768` support without conflicting with host `libssl3` and eliminating OpenSSL 3.x multi-core lock contention.
:::

```bash
# --- Ubuntu 22.04 (jammy) / 24.04 (noble) or Debian 12 (bookworm) ---
sudo install -d -m 0755 /usr/share/keyrings
curl -fsSL https://www.haproxy.com/download/haproxy/HAPROXY-key-community.asc \
  | sudo tee /usr/share/keyrings/HAPROXY-key-community.asc >/dev/null

. /etc/os-release
DISTRO_PATH=$([ "$ID" = "debian" ] && echo "debian" || echo "ubuntu")
echo "deb [signed-by=/usr/share/keyrings/HAPROXY-key-community.asc] https://www.haproxy.com/download/haproxy/performance/${DISTRO_PATH}/ha32 ${VERSION_CODENAME} main" \
  | sudo tee /etc/apt/sources.list.d/haproxy-performance.list

sudo apt-get update && sudo apt-get install -y haproxy-awslc
haproxy -vv | grep -E "USE_OPENSSL_AWSLC|SSL library version"
```

```bash
# --- RHEL / AlmaLinux / Rocky Linux / Oracle Linux 9 (el9, x86_64 & aarch64) ---
sudo dnf install -y dnf-plugins-core
sudo rpm --import https://www.haproxy.com/download/haproxy/HAPROXY-key-community.asc
sudo dnf config-manager --add-repo "https://www.haproxy.com/download/haproxy/performance/rhel/ha32/el9/$(uname -m)"
sudo dnf install -y haproxy-awslc
haproxy -vv | grep -E "USE_OPENSSL_AWSLC|SSL library version"
```

> **Note:** Official `haproxy-awslc` binaries are not published for EL8, Ubuntu 20.04, or Debian 11—on those hosts, use **Playbook 4 (HAProxy + Static AWS-LC Source Build)** below.

### 2. CodeIT Side-by-Side Isolated RPM & DEB Repository (EL 8–10 & Ubuntu 22.04–24.04 & Debian 12)

:::claim{level=official source=src-codeit-repo}
CodeIT packages modern OpenSSL (`openssl-quic-libs` on RPM / `libssl-quic*` on DEB, tracking OpenSSL 4.0+ with native ML-KEM and QUIC) **next to** the system OpenSSL rather than instead of it, leaving `sshd`, `dnf`, and `apt` untouched. Active LTS distros (EL 8–10, Ubuntu 22.04/24.04, Debian 12) are publicly accessible; EOL suites (Ubuntu 20.04, Debian 11, CentOS 7) require registering the server's egress IP on the CodeIT donor list (otherwise `HTTP 403`).
:::

```bash
# 1. Download setup locally, dry-run --print, and inspect the script before executing as root
curl -fsSLO https://repo.codeit.guru/setup
sh ./setup --print
less ./setup

# 2. Install the signed repository release package after inspection
sudo sh ./setup

# 3A. EL8 / EL9: enable the CodeIT DNF module stream and install Nginx or Apache HTTPD
sudo dnf module reset -y nginx && sudo dnf module enable -y nginx:codeit-stable
sudo dnf install -y nginx

# (Or Apache HTTPD with HTTP/2 & HTTP/3:)
sudo dnf module reset -y httpd && sudo dnf module enable -y httpd:codeit
sudo dnf install -y httpd mod_ssl mod_http2 mod_http3

# 3B. Debian 11–12 / Ubuntu 20.04–24.04 (pulls side-by-side libssl-quic* automatically)
sudo apt-get update && sudo apt-get install -y nginx
# (Or: sudo apt-get install -y apache2 libapache2-mod-http3)
```

> **Supply-Chain Governance Note:** Always review external third-party repositories against your organization's package-trust policy and verify negotiated TLS groups after upgrades.

---

## Choosing a Custom Build Stack: OpenSSL 3.5 vs AWS-LC vs BoringSSL vs Tongsuo

When organizational policy requires **zero external third-party repositories**, statically linking a modern cryptographic library from upstream source is the gold standard. Beyond OpenSSL 3.5+, you can compile directly against **[[aws-lc]]** or **[[boringssl]]**:

| Dimension | [[openssl-3-5]] (`3.5.6 LTS`) | [[aws-lc]] (`v5.16.0` / FIPS) | [[boringssl]] (Google `main`) | [[tongsuo]] (`8.5.0+`) |
| --- | --- | --- | --- | --- |
| **Ecosystem Pedigree** | Standard upstream LTS baseline | AWS-maintained BoringSSL derivative (CloudFront, HAProxy, Rustls) | Google-maintained (Chrome, Cloudflare, Envoy, OpenLiteSpeed) | Chinese GM/T (TLCP) + NIST FIPS 203 dual-stack |
| **Versioning & Releases** | Strict SemVer + 5-year LTS | **Strict SemVer tags (`v5.16.0`) + FIPS branch** | **No SemVer releases** (rolling `main`; pin exact Git commits) | SemVer releases |
| **Multi-Core Handshake CPS** | Good (improved in 3.5, some lock overhead at high core counts) | **Exceptional (lock-free BoringSSL architecture + assembly tuning)** | **Exceptional (lean lock-free TLS state machine)** | Good |
| **Legacy OS Toolchain Requirement** | Low (`Make + Perl`, C89/C99) | **Low (`CMake ≥ 3.5` + `C++11`; compiles on stock EL8 GCC 8.5 without Go)** | **Moderate–High (`CMake ≥ 3.22` + `Ninja` + `C++17`; needs `gcc-toolset-12` on EL8)** | Low (matches OpenSSL) |
| **Server Compatibility** | ✅ Nginx / ✅ Apache `mod_ssl` / ✅ HAProxy | ✅ **Nginx** / ✅ **HAProxy (`USE_OPENSSL_AWSLC=1`)** / ❌ Apache `mod_ssl` | ✅ **Nginx** / ✅ **Envoy** / ⚠️ HAProxy (AWS-LC preferred) / ❌ **Apache `mod_ssl` incompatible** | ✅ Nginx / ✅ Tengine / Angie |

---

## Playbook 1: Nginx Static Embedded OpenSSL 3.5.6 LTS Build (Simplest Universal Track)

[[nginx]] natively supports `--with-openssl=<openssl-source-dir>` (pointing to an **unpacked OpenSSL source tree**). Nginx builds `libssl.a` and `libcrypto.a` during compilation and links them **statically** into `/opt/nginx-pqc/sbin/nginx` with zero `libssl.so` runtime dependency.

> **Single-Crypto-Stack-Per-Process Rule:** Never `load_module` distro-packaged `.so` modules (`/usr/lib*/nginx/modules/*.so`) linked against system `libssl.so` into a statically built Nginx binary. Compile required modules together from source and install under `/opt/nginx-pqc`.

```bash
#!/usr/bin/env bash
set -euo pipefail

OPENSSL_VER="3.5.6"
NGINX_VER="1.30.9"
BUILD_ROOT="/usr/local/src/pqc-nginx-openssl"
PREFIX_NGINX="/opt/nginx-pqc"
mkdir -p "$BUILD_ROOT" && cd "$BUILD_ROOT"

# 1. Install build toolchain (recommended inside an ephemeral matching distro container)
if [ -f /etc/redhat-release ]; then
  sudo dnf groupinstall -y "Development Tools"
  sudo dnf install -y perl-IPC-Cmd perl-Pod-Html perl-FindBin pcre2-devel zlib-devel curl tar gnupg2
else
  sudo apt-get update
  sudo apt-get install -y build-essential perl libpcre2-dev zlib1g-dev curl ca-certificates gnupg
fi

# 2. Fetch official tarballs and verify SHA-256 integrity
curl -fsSLO "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VER}/openssl-${OPENSSL_VER}.tar.gz"
curl -fsSLO "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VER}/openssl-${OPENSSL_VER}.tar.gz.sha256"
echo "$(awk '{print $1}' "openssl-${OPENSSL_VER}.tar.gz.sha256")  openssl-${OPENSSL_VER}.tar.gz" | sha256sum -c -

curl -fsSLO "https://nginx.org/download/nginx-${NGINX_VER}.tar.gz"
tar -xzf "openssl-${OPENSSL_VER}.tar.gz"
tar -xzf "nginx-${NGINX_VER}.tar.gz"

# 3. Compile Nginx with static embedded OpenSSL 3.5.6 into /opt/nginx-pqc
cd "nginx-${NGINX_VER}"
./configure \
  --prefix="$PREFIX_NGINX" \
  --sbin-path="${PREFIX_NGINX}/sbin/nginx" \
  --modules-path="${PREFIX_NGINX}/modules" \
  --conf-path="${PREFIX_NGINX}/conf/nginx.conf" \
  --error-log-path="${PREFIX_NGINX}/logs/error.log" \
  --http-log-path="${PREFIX_NGINX}/logs/access.log" \
  --pid-path=/run/nginx-pqc.pid \
  --with-threads --with-file-aio --with-compat \
  --with-http_ssl_module --with-http_v2_module --with-http_v3_module \
  --with-http_realip_module --with-http_stub_status_module --with-http_gzip_static_module \
  --with-stream --with-stream_ssl_module --with-stream_ssl_preread_module \
  --with-openssl="${BUILD_ROOT}/openssl-${OPENSSL_VER}" \
  --with-openssl-opt="no-tests"

make -j"$(nproc)"
sudo make install
/opt/nginx-pqc/sbin/nginx -V
readelf -d /opt/nginx-pqc/sbin/nginx | grep -E 'NEEDED.*lib(ssl|crypto)' && exit 1 || echo "OK: OpenSSL 3.5.6 statically embedded"
```

---

## Playbook 2: Nginx Static Build with Google BoringSSL or Amazon AWS-LC (High-CPS HTTP/3 + PQC)

For high-throughput TLS termination and HTTP/3 (QUIC) edge nodes, compiling [[nginx]] statically against **[[aws-lc]]** or **[[boringssl]]** requires **three critical differences** compared to standard OpenSSL builds:

1. **Do not pass `--with-openssl=`:** That flag expects OpenSSL's Makefile tree. Because AWS-LC and BoringSSL use **CMake**, pre-build static `libssl.a` and `libcrypto.a` first, then pass `--with-cc-opt` and `--with-ld-opt` to Nginx.
2. **Append `-lstdc++ -lpthread -ldl` after `libssl.a` in `--with-ld-opt`:** Both BoringSSL and AWS-LC implement `libssl` internals in **C++**, whereas Nginx links with a C compiler driver. Omitting `-lstdc++` produces `undefined reference to operator new / __gxx_personality_v0` link errors.
3. **Curve Naming Differences & Legacy Override Guard:** BoringSSL and AWS-LC prioritize `X25519MLKEM768` by default in TLS 1.3. Per upstream `ssl/ssl_key_share.cc` (`kNamedGroups`), **BoringSSL and AWS-LC register P-256 as `prime256v1` / `P-256` (not `secp256r1`)**, and Google BoringSSL `main` implements `X25519MLKEM768` + `MLKEM1024` (omitting `SecP256r1MLKEM768`, which OpenSSL 3.5 and AWS-LC support)—making `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;` the safe portable list across all three stacks.

### Option 2A: Nginx + Static AWS-LC `v5.16.0` (Versioned Releases; Works on Stock EL8 GCC 8.5)

:::claim{level=official source=src-aws-lc-releases}
Per AWS-LC `v5.16.0` upstream `CMakeLists.txt` (`cmake_minimum_required(VERSION 3.5..3.31)` and `CMAKE_CXX_STANDARD 11`), AWS-LC compiles cleanly with `-DDISABLE_GO=ON` on stock AlmaLinux 8 / Rocky 8 / Debian 11 / Ubuntu 20.04 toolchains without installing Go or upgrading GCC.
:::

```bash
#!/usr/bin/env bash
set -euo pipefail

AWSLC_VER="5.16.0"
NGINX_VER="1.30.9"
BUILD_ROOT="/usr/local/src/pqc-nginx-awslc"
PREFIX_AWSLC="/opt/aws-lc-static"
PREFIX_NGINX="/opt/nginx-pqc"
mkdir -p "$BUILD_ROOT" && cd "$BUILD_ROOT"

# 1. Install C/C++ and CMake build dependencies (Go is not required with -DDISABLE_GO=ON)
if [ -f /etc/redhat-release ]; then
  sudo dnf groupinstall -y "Development Tools"
  sudo dnf install -y cmake perl pcre2-devel zlib-devel curl tar
else
  sudo apt-get update
  sudo apt-get install -y build-essential cmake perl libpcre2-dev zlib1g-dev curl ca-certificates
fi

# 2. Build static AWS-LC (produces libssl.a and libcrypto.a only)
curl -fsSL -o "aws-lc-${AWSLC_VER}.tar.gz" "https://github.com/aws/aws-lc/archive/refs/tags/v${AWSLC_VER}.tar.gz"
tar -xzf "aws-lc-${AWSLC_VER}.tar.gz"
cmake -B "aws-lc-${AWSLC_VER}/build" -S "aws-lc-${AWSLC_VER}" \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=OFF \
  -DBUILD_TESTING=OFF \
  -DDISABLE_GO=ON \
  -DCMAKE_INSTALL_PREFIX="$PREFIX_AWSLC"
cmake --build "aws-lc-${AWSLC_VER}/build" --parallel "$(nproc)"
sudo cmake --install "aws-lc-${AWSLC_VER}/build"

AWSLC_LIB="${PREFIX_AWSLC}/lib64"
[ -d "$AWSLC_LIB" ] || AWSLC_LIB="${PREFIX_AWSLC}/lib"

# 3. Statically link AWS-LC (.a) + -lstdc++ into Nginx
curl -fsSLO "https://nginx.org/download/nginx-${NGINX_VER}.tar.gz"
tar -xzf "nginx-${NGINX_VER}.tar.gz" && cd "nginx-${NGINX_VER}"

./configure \
  --prefix="$PREFIX_NGINX" \
  --sbin-path="${PREFIX_NGINX}/sbin/nginx" \
  --modules-path="${PREFIX_NGINX}/modules" \
  --conf-path="${PREFIX_NGINX}/conf/nginx.conf" \
  --error-log-path="${PREFIX_NGINX}/logs/error.log" \
  --http-log-path="${PREFIX_NGINX}/logs/access.log" \
  --pid-path=/run/nginx-pqc.pid \
  --with-threads --with-file-aio --with-compat \
  --with-http_ssl_module --with-http_v2_module --with-http_v3_module \
  --with-http_realip_module --with-http_stub_status_module --with-http_gzip_static_module \
  --with-stream --with-stream_ssl_module --with-stream_ssl_preread_module \
  --with-cc-opt="-I${PREFIX_AWSLC}/include" \
  --with-ld-opt="-L${AWSLC_LIB} ${AWSLC_LIB}/libssl.a ${AWSLC_LIB}/libcrypto.a -lstdc++ -lpthread -ldl"

make -j"$(nproc)"
sudo make install
/opt/nginx-pqc/sbin/nginx -V
readelf -d /opt/nginx-pqc/sbin/nginx | grep -E 'NEEDED.*lib(ssl|crypto)' && exit 1 || echo "OK: AWS-LC statically embedded"
```

### Option 2B: Nginx + Static Google BoringSSL (Chrome / Cloudflare Stack)

> **Toolchain Prerequisites:** Current [[boringssl]] `main` requires **`CMake ≥ 3.22`** and **`C++17` (GCC ≥ 10 recommended)**. AlmaLinux 8 / Rocky 8 AppStream includes CMake 3.26 and `gcc-toolset-12`; on Debian 11 / Ubuntu 20.04 (where stock CMake is `< 3.22`), prefer **Option 2A (AWS-LC)** or build inside a container. Always pin `BORINGSSL_COMMIT` for reproducible builds.

```bash
#!/usr/bin/env bash
set -euo pipefail

# Pin an audited BoringSSL commit hash for reproducible builds (update periodically)
BORINGSSL_COMMIT="d6467d0883ec51ec0a1f91736b0fb45c7ae8268f"
NGINX_VER="1.30.9"
BUILD_ROOT="/usr/local/src/pqc-nginx-boringssl"
PREFIX_BSSL="/opt/boringssl-static"
PREFIX_NGINX="/opt/nginx-pqc"
mkdir -p "$BUILD_ROOT" && cd "$BUILD_ROOT"

# 1. Install CMake (>=3.22), Ninja, and C++17 toolchain (auto-enables gcc-toolset-12 on EL8)
if [ -f /etc/redhat-release ]; then
  sudo dnf install -y epel-release
  sudo dnf install -y gcc-toolset-12 gcc gcc-c++ cmake ninja-build git perl pcre2-devel zlib-devel curl tar
  if [ -f /opt/rh/gcc-toolset-12/enable ]; then
    # shellcheck disable=SC1091
    . /opt/rh/gcc-toolset-12/enable
  fi
else
  sudo apt-get update
  sudo apt-get install -y build-essential cmake ninja-build git perl libpcre2-dev zlib1g-dev curl ca-certificates
fi

# 2. Fetch pinned BoringSSL commit and build static archives (.a)
git init boringssl && cd boringssl
git remote add origin https://github.com/google/boringssl.git
git fetch --depth 1 origin "$BORINGSSL_COMMIT"
git checkout FETCH_HEAD

cmake -GNinja -B build \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=OFF \
  -DBUILD_TESTING=OFF \
  -DCMAKE_INSTALL_PREFIX="$PREFIX_BSSL"
ninja -C build
sudo cmake --install build
cd "$BUILD_ROOT"

BSSL_LIB="${PREFIX_BSSL}/lib64"
[ -d "$BSSL_LIB" ] || BSSL_LIB="${PREFIX_BSSL}/lib"

# 3. Build Nginx statically linked against BoringSSL (-lstdc++ resolves BoringSSL C++ symbols)
curl -fsSLO "https://nginx.org/download/nginx-${NGINX_VER}.tar.gz"
tar -xzf "nginx-${NGINX_VER}.tar.gz" && cd "nginx-${NGINX_VER}"

./configure \
  --prefix="$PREFIX_NGINX" \
  --sbin-path="${PREFIX_NGINX}/sbin/nginx" \
  --modules-path="${PREFIX_NGINX}/modules" \
  --conf-path="${PREFIX_NGINX}/conf/nginx.conf" \
  --error-log-path="${PREFIX_NGINX}/logs/error.log" \
  --http-log-path="${PREFIX_NGINX}/logs/access.log" \
  --pid-path=/run/nginx-pqc.pid \
  --with-threads --with-file-aio --with-compat \
  --with-http_ssl_module --with-http_v2_module --with-http_v3_module \
  --with-http_realip_module --with-http_stub_status_module --with-http_gzip_static_module \
  --with-stream --with-stream_ssl_module --with-stream_ssl_preread_module \
  --with-cc-opt="-I${PREFIX_BSSL}/include" \
  --with-ld-opt="-L${BSSL_LIB} ${BSSL_LIB}/libssl.a ${BSSL_LIB}/libcrypto.a -lstdc++ -lpthread -ldl"

make -j"$(nproc)"
sudo make install
/opt/nginx-pqc/sbin/nginx -V
readelf -d /opt/nginx-pqc/sbin/nginx | grep -E 'NEEDED.*lib(ssl|crypto)' && exit 1 || echo "OK: BoringSSL statically embedded"
```

Configure hybrid ML-KEM curves in `/opt/nginx-pqc/conf/conf.d/pqc-tls.conf` (included inside `http {}` of `/opt/nginx-pqc/conf/nginx.conf`, valid across OpenSSL 3.5+, AWS-LC, and BoringSSL):

```nginx
ssl_protocols TLSv1.3 TLSv1.2;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;

log_format pqc_audit '$remote_addr [$time_local] "$request" $status '
                     'proto=$ssl_protocol cipher=$ssl_cipher group=$ssl_curve';
```

---

## Playbook 3: Apache HTTPD (`mod_ssl`) Static OpenSSL 3.5.6 Build & Same-SONAME Hijack Guard

> **Compatibility Boundary:** [[apache-httpd]] `mod_ssl` relies on OpenSSL-specific APIs and **does not support BoringSSL or AWS-LC**. For custom Apache PQC builds on legacy hosts, use **statically embedded OpenSSL 3.5.6 LTS** below (or the CodeIT isolated repo above).

### 1. Two Critical Linker Traps: Same-SONAME `libcrypto.so.3` Hijacking & Dual-OpenSSL Crashes

1. **Same-SONAME `libcrypto.so.3` Hijacking on Ubuntu 22.04/24.04, Debian 12, and RHEL/Rocky/Alma 9:**
   - Stock OpenSSL 3.0 and OpenSSL 3.5 share the **exact same SONAME (`libcrypto.so.3` / `libssl.so.3`)**. With a dynamic-RPATH `mod_ssl.so`, `httpd` loads distro `libaprutil-1.so` first, pulling `/usr/lib*/libcrypto.so.3` (3.0.x) into memory; glibc then considers `libcrypto.so.3` satisfied and **ignores `mod_ssl.so`'s `DT_RUNPATH` (`/opt/openssl-3.5`)**.
2. **Dual-OpenSSL Crashes (`Segfault`) on AlmaLinux 8 / Debian 11 / Ubuntu 20.04:**
   - Mixing `libcrypto.so.1.1`-linked in-process modules (`mod_php`, `mod_curl`) crashes workers. Always run PHP via **`php-fpm` (`mod_proxy_fcgi`)**.

### 2. Static `mod_ssl` + OpenSSL 3.5.6 Build Script

Compile OpenSSL 3.5.6 with `no-shared -fPIC` (`libssl.a` / `libcrypto.a` only) under `/opt/openssl-3.5-static` and bake `mod_ssl` statically into `/opt/httpd-pqc/bin/httpd` via `--enable-ssl-staticlib-deps --enable-mods-static=ssl`:

```bash
#!/usr/bin/env bash
set -euo pipefail

OPENSSL_VER="3.5.6"
HTTPD_VER="2.4.67"
PREFIX_SSL="/opt/openssl-3.5-static"
PREFIX_HTTPD="/opt/httpd-pqc"
mkdir -p /usr/local/src/pqc-httpd && cd /usr/local/src/pqc-httpd

# 1. Install build toolchain plus APR, Expat, PCRE2, and nghttp2 (HTTP/2) headers
if [ -f /etc/redhat-release ]; then
  sudo dnf groupinstall -y "Development Tools"
  sudo dnf install -y perl-IPC-Cmd perl-Pod-Html perl-FindBin apr-devel apr-util-devel \
    expat-devel pcre2-devel nghttp2-devel zlib-devel curl tar
else
  sudo apt-get update
  sudo apt-get install -y build-essential perl libapr1-dev libaprutil1-dev \
    libexpat1-dev libpcre2-dev libnghttp2-dev zlib1g-dev curl ca-certificates
fi

# 2. Build static PIC OpenSSL 3.5.6 into /opt/openssl-3.5-static (.a only, immune to SONAME hijacking)
curl -fsSLO "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VER}/openssl-${OPENSSL_VER}.tar.gz"
curl -fsSLO "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VER}/openssl-${OPENSSL_VER}.tar.gz.sha256"
echo "$(awk '{print $1}' "openssl-${OPENSSL_VER}.tar.gz.sha256")  openssl-${OPENSSL_VER}.tar.gz" | sha256sum -c -
tar -xzf "openssl-${OPENSSL_VER}.tar.gz" && cd "openssl-${OPENSSL_VER}"
./Configure --prefix="$PREFIX_SSL" --openssldir="$PREFIX_SSL" no-shared -fPIC zlib no-tests
make -j"$(nproc)" && sudo make install_sw

# 3. Build Apache HTTPD 2.4 with static mod_ssl + OpenSSL 3.5.6
cd /usr/local/src/pqc-httpd
curl -fsSLO "https://archive.apache.org/dist/httpd/httpd-${HTTPD_VER}.tar.gz"
curl -fsSLO "https://archive.apache.org/dist/httpd/httpd-${HTTPD_VER}.tar.gz.sha256"
echo "$(awk '{print $1}' "httpd-${HTTPD_VER}.tar.gz.sha256")  httpd-${HTTPD_VER}.tar.gz" | sha256sum -c -
tar -xzf "httpd-${HTTPD_VER}.tar.gz" && cd "httpd-${HTTPD_VER}"

./configure \
  --prefix="$PREFIX_HTTPD" \
  --enable-so --enable-ssl \
  --with-ssl="$PREFIX_SSL" \
  --enable-ssl-staticlib-deps \
  --enable-mods-static=ssl \
  --enable-http2 --enable-rewrite --enable-proxy --enable-proxy-fcgi \
  --with-mpm=event

make -j"$(nproc)" && sudo make install
test -f "${PREFIX_HTTPD}/modules/mod_http2.so"
grep -q 'conf/extra/pqc-ssl.conf' "${PREFIX_HTTPD}/conf/httpd.conf" \
  || echo 'Include conf/extra/pqc-ssl.conf' | sudo tee -a "${PREFIX_HTTPD}/conf/httpd.conf" >/dev/null

# 4. Safe readelf check (never executes DSOs) confirming zero system .so.1.1 / .so.3 linkage
readelf -d /opt/httpd-pqc/bin/httpd | grep -E 'NEEDED.*lib(ssl|crypto)\.so' && exit 1 || echo "OK: httpd statically embeds OpenSSL 3.5.6"
```

Configure hybrid ML-KEM groups in `/opt/httpd-pqc/conf/extra/pqc-ssl.conf` (explicitly included in `httpd.conf` above):

```apache
SSLProtocol             -all +TLSv1.3 +TLSv1.2
SSLOpenSSLConfCmd       Groups X25519MLKEM768:X25519:secp256r1:secp384r1
```

---

## Playbook 4: HAProxy 3.2.28+ Static AWS-LC (`USE_OPENSSL_AWSLC=1`) or Isolated OpenSSL 3.5.6

On distributions not covered by the official `haproxy-awslc` binary repo (such as **AlmaLinux 8 / Rocky 8 / Ubuntu 20.04 / Debian 11**), compile [[haproxy]] (`≥ 3.2.3`, here `3.2.28`) statically against **[[aws-lc]]** using HAProxy's first-class **`USE_OPENSSL_AWSLC=1`** Makefile target (track the latest `3.2.x` patch release periodically).

> **Static Linker Note:** HAProxy's `Makefile` adds `-lssl -lcrypto` automatically under `USE_OPENSSL_AWSLC=1`, so pass **`ADDLIB="-lstdc++"`** when linking static AWS-LC `libssl.a` to resolve C++ runtime symbols cleanly.

```bash
#!/usr/bin/env bash
set -euo pipefail

AWSLC_VER="5.16.0"
HAPROXY_VER="3.2.28"
PREFIX_AWSLC="/opt/aws-lc-static"
PREFIX_HAPROXY="/opt/haproxy-pqc"
mkdir -p /usr/local/src/pqc-haproxy-awslc && cd /usr/local/src/pqc-haproxy-awslc

# 1. Build static AWS-LC v5.16.0 into /opt/aws-lc-static if not already present
if [ ! -d "${PREFIX_AWSLC}/include/openssl" ]; then
  if [ -f /etc/redhat-release ]; then
    sudo dnf groupinstall -y "Development Tools"
    sudo dnf install -y cmake perl pcre2-devel zlib-devel curl tar
  else
    sudo apt-get update
    sudo apt-get install -y build-essential cmake perl libpcre2-dev zlib1g-dev curl ca-certificates
  fi
  curl -fsSL -o "aws-lc-${AWSLC_VER}.tar.gz" "https://github.com/aws/aws-lc/archive/refs/tags/v${AWSLC_VER}.tar.gz"
  tar -xzf "aws-lc-${AWSLC_VER}.tar.gz"
  cmake -B "aws-lc-${AWSLC_VER}/build" -S "aws-lc-${AWSLC_VER}" \
    -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF -DDISABLE_GO=ON \
    -DCMAKE_INSTALL_PREFIX="$PREFIX_AWSLC"
  cmake --build "aws-lc-${AWSLC_VER}/build" --parallel "$(nproc)"
  sudo cmake --install "aws-lc-${AWSLC_VER}/build"
fi

AWSLC_LIB="${PREFIX_AWSLC}/lib64"
[ -d "$AWSLC_LIB" ] || AWSLC_LIB="${PREFIX_AWSLC}/lib"

# 2. Fetch, verify, and statically link HAProxy 3.2.28 with USE_OPENSSL_AWSLC=1 + ADDLIB="-lstdc++"
curl -fsSLO "https://www.haproxy.org/download/3.2/src/haproxy-${HAPROXY_VER}.tar.gz"
curl -fsSLO "https://www.haproxy.org/download/3.2/src/haproxy-${HAPROXY_VER}.tar.gz.sha256"
echo "$(awk '{print $1}' "haproxy-${HAPROXY_VER}.tar.gz.sha256")  haproxy-${HAPROXY_VER}.tar.gz" | sha256sum -c -
tar -xzf "haproxy-${HAPROXY_VER}.tar.gz" && cd "haproxy-${HAPROXY_VER}"

make -j"$(nproc)" TARGET=linux-glibc \
  USE_OPENSSL_AWSLC=1 \
  USE_QUIC=1 \
  USE_PCRE2=1 USE_PCRE2_JIT=1 \
  USE_ZLIB=1 \
  SSL_INC="${PREFIX_AWSLC}/include" \
  SSL_LIB="$AWSLC_LIB" \
  ADDLIB="-lstdc++"

sudo make install PREFIX="$PREFIX_HAPROXY"
"${PREFIX_HAPROXY}/sbin/haproxy" -vv | grep -E "USE_OPENSSL_AWSLC|SSL library version"
```

Configure hybrid ML-KEM curves in `/etc/haproxy/haproxy.cfg` and validate syntax:

```ini title="/etc/haproxy/haproxy.cfg"
global
    ssl-default-bind-options ssl-min-ver TLSv1.2
    ssl-default-bind-curves X25519MLKEM768:X25519:prime256v1:secp384r1
```

```bash
/opt/haproxy-pqc/sbin/haproxy -c -f /etc/haproxy/haproxy.cfg
```

---

## Containerized Packaging (`nfpm`) & Open-Source Build Automation

To keep compilers off production servers, run the scripts above inside an ephemeral container matching your target distro and package `/opt/<service>-pqc` into internal `.rpm` / `.deb` artifacts:

:::claim{level=official source=src-nfpm,src-nginx-build-cli,src-centminmod}
Mature open-source projects reduce ongoing CVE rebuild toil across OpenSSL 3.5, AWS-LC, and BoringSSL:
- **[`cubicdaiya/nginx-build`](https://github.com/cubicdaiya/nginx-build):** Go CLI automating reproducible static Nginx builds against custom OpenSSL 3.5+ or BoringSSL trees.
- **[`goreleaser/nfpm`](https://github.com/goreleaser/nfpm):** Packages `/opt/nginx-pqc` or `/opt/haproxy-pqc` plus dedicated systemd units into `.rpm` and `.deb` packages from one `nfpm.yaml`.
- **[`centminmod/centminmod`](https://github.com/centminmod/centminmod):** Open-source EL8/EL9 stack supporting switchable OpenSSL 3.5+, [[aws-lc]], and [[boringssl]] Nginx builds.
- **[`webserver-llc/angie`](https://github.com/webserver-llc/angie):** Drop-in open-source Nginx fork compatible with `--with-openssl` and static AWS-LC builds.
:::

---

## Three-Layer Verification with UpdateTLS Offline Probe

Traditional vulnerability scanners inspect only `rpm -q openssl` or `/usr/bin/openssl version` and falsely report legacy servers running isolated repos or statically linked OpenSSL 3.5 / AWS-LC / BoringSSL builds as classical-only.

**UpdateTLS Offline Probe (`v2.16.0+`) attributes custom PQC deployments across three independent layers:**
1. **Isolated Package Attribution (`package_db`):** Recognizes side-by-side packages including `haproxy-awslc`, `openssl-quic-libs` / `libssl-quic*` (CodeIT), and `openssl35` (GetPageSpeed);
2. **Binary & Runtime Memory Attribution (`binary_capability`):** Inspects `/proc/<pid>/exe` ELF `.rodata` multi-markers for statically embedded **OpenSSL 3.5+, AWS-LC, and BoringSSL**, plus `/proc/<pid>/maps` for isolated `.so` libraries;
3. **Loopback Live Handshake Verification (`Observed Live`):** Executes real local `127.0.0.1` TLS 1.3 `X25519MLKEM768` handshakes.

```bash
# Option A: Recommended for strict compliance / production hosts (pre-verified static single binary from GitHub Releases)
./updatetls probe --target 'https://127.0.0.1:443?sni=example.com' --out ./pqc-verify

# Option B: Download and inspect probe.sh locally first (probe.sh verifies the release archive against SHA256SUMS before running)
curl -fsSLO https://updatetls.com/probe.sh && less ./probe.sh && sh ./probe.sh
```

## Live-Tested Lab Evidence (`ovh-pve`, 2026-12-13)

- **Rocky Linux 9.9 same-host contrast**: on one KVM VM, policy-bound `httpd (443)`, `MariaDB (3306)`, and `Valkey 8.1.12 (6380)` all negotiated classical **`X25519`** under `DEFAULT` `crypto-policy`, whereas source-compiled `nginx/1.28.0 --with-openssl=openssl-3.5.0` (`8443`) and standalone `caddy 2.11.9` (`9443`) bypassed host policy and negotiated **`X25519MLKEM768`** live (`hint:openssl-static-with-mlkem:3.5.0`).
- **Debian 12 (`OpenSSL 3.0.22`) + Caddy 2.11.9**: host OpenSSL 3.0 reported `classical_only`, while local `caddy (443)` independently negotiated **`X25519MLKEM768`** via Go 1.26 stdlib.
- **macOS 14.8.9 (`darwin/amd64`)**: stock `LibreSSL 3.3.6` reported `classical_only`, while local `OpenSSH 9.9p2` (`22`) advertised **`sntrup761x25519-sha512`** live.
