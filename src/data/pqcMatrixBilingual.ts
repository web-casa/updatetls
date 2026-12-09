import type { Lang } from '../i18n/config';

export type MatrixStatus = 'default' | 'capable' | 'partial' | 'unsupported';
export type MatrixCategory = 'distro' | 'library' | 'webserver' | 'ssh-proxy' | 'runtime-db';

export interface LocalizedText {
  en: string;
  zh: string;
}

export interface DistroRow {
  target: string;
  version: string;
  status: MatrixStatus;
  note: LocalizedText;
}

export interface MatrixItem {
  slug: string;
  name: string;
  category: MatrixCategory;
  status: MatrixStatus;
  minPqcVersion: string;
  defaultEnabledVersion: string;
  capabilities: {
    mlKemTls: string;
    mlDsaSig: string;
    x509MlDsa: string;
    mtcSupport: string;
  };
  summary: LocalizedText;
  gotcha: LocalizedText;
  upgradePath: LocalizedText;
  verifyCommand: string;
  generatorPreset?: { os: string; service: string };
  distroRows: DistroRow[];
  evidence: {
    source: string;
    url: string;
    verifiedAt: string;
  };
}

export const MATRIX_ITEMS: MatrixItem[] = [
  {
    slug: 'debian-13',
    name: 'Debian 13 (Trixie)',
    category: 'distro',
    status: 'default',
    minPqcVersion: '13.0',
    defaultEnabledVersion: '13.0 (OpenSSL 3.5 + OpenSSH 10.0)',
    capabilities: { mlKemTls: 'Default (X25519MLKEM768)', mlDsaSig: 'OpenSSL 3.5', x509MlDsa: 'OpenSSL 3.5', mtcSupport: 'Not yet verified' },
    summary: {
      en: 'Ships OpenSSL 3.5 and OpenSSH 10.0 out of the box, making it the cleanest Debian LTS baseline for post-quantum hybrid TLS and SSH.',
      zh: '官方仓库直接内置 OpenSSL 3.5 与 OpenSSH 10.0，是 Debian 系列部署混合后量子 TLS 与 SSH 最省心的生产基线。',
    },
    gotcha: {
      en: 'Upgraded Nginx/Apache configs often keep legacy `ssl_ecdh_curve X25519:secp384r1;`, which silently disables OpenSSL 3.5’s default ML-KEM groups. Docker containers running bookworm images remain classical-only.',
      zh: '从旧系统迁移过来的 Nginx/Apache 配置常残留 `ssl_ecdh_curve X25519:secp384r1;`，会静默覆盖 OpenSSL 3.5 默认的 ML-KEM 组；同时基于 bookworm 的 Docker 容器仍停留在 OpenSSL 3.0。',
    },
    upgradePath: {
      en: 'Audit `/etc/nginx` and `/etc/ssh/sshd_config` for explicit curve/KEX pinning, then verify live listening ports with the UpdateTLS Go 1.27 probe.',
      zh: '排查 `/etc/nginx` 与 `/etc/ssh/sshd_config` 中的显式曲线/KEX 锁定，并用 UpdateTLS Go 1.27 探针对监听端口执行实测验证。',
    },
    verifyCommand: 'openssl version && openssl list -kem-algorithms | grep -i ML-KEM',
    generatorPreset: { os: 'debian-13', service: 'nginx' },
    distroRows: [
      { target: 'OpenSSL', version: '3.5.x', status: 'default', note: { en: 'Native FIPS 203/204/205 in default provider', zh: '默认 provider 原生支持 FIPS 203/204/205' } },
      { target: 'OpenSSH', version: '10.0p2', status: 'default', note: { en: 'mlkem768x25519-sha256 preferred by default', zh: '默认优先协商 mlkem768x25519-sha256' } },
      { target: 'Nginx / HAProxy', version: 'Linked to 3.5', status: 'capable', note: { en: 'Requires TLS 1.3 without classical-only curve pin', zh: '需开启 TLS 1.3 且不被旧曲线指令锁死' } },
    ],
    evidence: { source: 'Debian Trixie Package Tracker', url: 'https://tracker.debian.org/pkg/openssl', verifiedAt: '2026-12-09' },
  },
  {
    slug: 'debian-12',
    name: 'Debian 12 (Bookworm)',
    category: 'distro',
    status: 'unsupported',
    minPqcVersion: 'N/A (Stock OpenSSL 3.0.15)',
    defaultEnabledVersion: 'Not in stock repo',
    capabilities: { mlKemTls: 'Unsupported in stock', mlDsaSig: 'Unsupported', x509MlDsa: 'Unsupported', mtcSupport: 'Unsupported' },
    summary: {
      en: 'Stock Bookworm ships OpenSSL 3.0.15 and OpenSSH 9.2 (pre-NIST sntrup761 only). System-linked Nginx and PostgreSQL cannot negotiate X25519MLKEM768.',
      zh: 'Bookworm 官方源自带 OpenSSL 3.0.15 与 OpenSSH 9.2（仅支持非 NIST 标准 sntrup761），系统动态链接的 Nginx/PostgreSQL 无法协商 X25519MLKEM768。',
    },
    gotcha: {
      en: 'Adding `ssl_ecdh_curve X25519MLKEM768;` to stock Nginx fails `nginx -t` immediately. You also cannot use host `openssl s_client` to probe PQC containers on this machine — use our static Go 1.27 CLI instead.',
      zh: '在 stock Nginx 中直接添加 `ssl_ecdh_curve X25519MLKEM768;` 会导致 `nginx -t` 直接报错；且宿主机自带 `openssl` 也无法测试本机容器是否开启了 PQC，需用静态 Go 1.27 探针实测。',
    },
    upgradePath: {
      en: 'Upgrade to Debian 13 (Trixie), or front HTTPS traffic with a static Go 1.24+/1.27 binary such as Caddy 2.10+.',
      zh: '计划升级至 Debian 13 (Trixie)，或在不动系统库的前提下前置 Caddy 2.10+（Go 1.24+ 静态编译）终结 HTTPS。',
    },
    verifyCommand: 'updatetls probe --target 127.0.0.1:443 --sni example.com',
    generatorPreset: { os: 'debian-12', service: 'caddy' },
    distroRows: [
      { target: 'OpenSSL', version: '3.0.15', status: 'unsupported', note: { en: 'No native FIPS 203 ML-KEM', zh: '无原生 FIPS 203 ML-KEM' } },
      { target: 'OpenSSH', version: '9.2p1', status: 'partial', note: { en: 'sntrup761 only, no ML-KEM-768', zh: '仅支持 sntrup761，无 ML-KEM-768' } },
      { target: 'Go 1.27 Static Binaries', version: 'Independent', status: 'default', note: { en: 'Runs cleanly (glibc 2.36 / kernel 6.1)', zh: '独立于系统 OpenSSL 直接协商 PQC' } },
    ],
    evidence: { source: 'Debian Bookworm Packages', url: 'https://packages.debian.org/bookworm/openssl', verifiedAt: '2026-12-09' },
  },
  {
    slug: 'debian-11',
    name: 'Debian 11 (Bullseye LTS)',
    category: 'distro',
    status: 'unsupported',
    minPqcVersion: 'N/A (OpenSSL 1.1.1w)',
    defaultEnabledVersion: 'Not supported',
    capabilities: { mlKemTls: 'Unsupported', mlDsaSig: 'Unsupported', x509MlDsa: 'Unsupported', mtcSupport: 'Unsupported' },
    summary: {
      en: 'Legacy LTS running OpenSSL 1.1.1w and glibc 2.31 (kernel 5.10). Stock daemons have zero post-quantum capability, though static Go 1.27 binaries run cleanly.',
      zh: '老旧 LTS 系统，自带 OpenSSL 1.1.1w 与 glibc 2.31（内核 5.10）。系统服务无任何后量子能力，但纯静态 Go 1.27 二进制可直接运行审计。',
    },
    gotcha: {
      en: 'Many modern Rust `gnu` binaries crash on Bullseye with `GLIBC_2.34 not found`. Always use `CGO_ENABLED=0` Go or `musl` static tools.',
      zh: '大量新版 Rust `gnu` 动态二进制会在 Debian 11 上直接报 `GLIBC_2.34 not found`；务必使用 `CGO_ENABLED=0` 静态 Go 或 `musl` 工具。',
    },
    upgradePath: {
      en: 'Plan OS lifecycle migration to Debian 13, or terminate public TLS on a modern edge/Caddy 2.10+ layer.',
      zh: '规划操作系统迁移至 Debian 13，或短期通过外置 Caddy 2.10+ / 现代反代承接公网 TLS。',
    },
    verifyCommand: 'updatetls probe --out ./bullseye-audit',
    generatorPreset: { os: 'debian-12', service: 'caddy' },
    distroRows: [
      { target: 'OpenSSL', version: '1.1.1w', status: 'unsupported', note: { en: 'Upstream EOL 1.1.1 branch', zh: '上游已 EOL 的 1.1.1 分支' } },
      { target: 'glibc / Kernel', version: '2.31 / 5.10', status: 'capable', note: { en: 'Compatible with Go 1.27 static probe', zh: '兼容 Go 1.27 静态单二进制探针' } },
    ],
    evidence: { source: 'Debian LTS Tracker', url: 'https://wiki.debian.org/LTS', verifiedAt: '2026-12-09' },
  },
  {
    slug: 'rocky-linux-8',
    name: 'Rocky Linux 8 / RHEL 8',
    category: 'distro',
    status: 'unsupported',
    minPqcVersion: 'N/A (OpenSSL 1.1.1k)',
    defaultEnabledVersion: 'Not supported',
    capabilities: { mlKemTls: 'Unsupported', mlDsaSig: 'Unsupported', x509MlDsa: 'Unsupported', mtcSupport: 'Unsupported' },
    summary: {
      en: 'Widely deployed enterprise EL8 baseline with glibc 2.28, kernel 4.18, and OpenSSL 1.1.1k. System crypto-policies do not support NIST ML-KEM.',
      zh: '企业生产环境广泛服役的 EL8 基线，配备 glibc 2.28、内核 4.18 与 OpenSSL 1.1.1k，系统 crypto-policies 不支持 NIST ML-KEM。',
    },
    gotcha: {
      en: 'Because glibc is 2.28, tools compiled against newer Linux distros fail to launch. UpdateTLS ships a `CGO_ENABLED=0` Go 1.27 binary tested for EL8 so you can audit local containers and reverse proxies accurately.',
      zh: 'glibc 2.28 极老，多数新编译的动态工具无法启动；UpdateTLS 提供零 glibc 的 Go 1.27 静态二进制，可直接核验 EL8 上的容器或前置反代。',
    },
    upgradePath: {
      en: 'Migrate long-term workloads to Rocky Linux 10 (OpenSSL 3.5), or offload public TLS to Caddy 2.10+ / Envoy built with modern BoringSSL.',
      zh: '长期规划升级至 Rocky Linux 10（OpenSSL 3.5），短期可通过 Caddy 2.10+ 或新版 Envoy 终结公网 TLS。',
    },
    verifyCommand: 'updatetls probe --target 127.0.0.1:443 --out ./el8-audit',
    generatorPreset: { os: 'rhel-9', service: 'caddy' },
    distroRows: [
      { target: 'OpenSSL', version: '1.1.1k', status: 'unsupported', note: { en: 'No FIPS 203 ML-KEM support', zh: '无 FIPS 203 ML-KEM 支持' } },
      { target: 'glibc / Kernel', version: '2.28 / 4.18', status: 'capable', note: { en: 'Runs Go 1.27 static probe cleanly', zh: '可直接运行 Go 1.27 静态探针' } },
    ],
    evidence: { source: 'Rocky Linux 8 Lifecycle', url: 'https://endoflife.date/rocky-linux', verifiedAt: '2026-12-09' },
  },
  {
    slug: 'ubuntu-20-04',
    name: 'Ubuntu 20.04 LTS (Focal)',
    category: 'distro',
    status: 'unsupported',
    minPqcVersion: 'N/A (OpenSSL 1.1.1f)',
    defaultEnabledVersion: 'Not supported',
    capabilities: { mlKemTls: 'Unsupported', mlDsaSig: 'Unsupported', x509MlDsa: 'Unsupported', mtcSupport: 'Unsupported' },
    summary: {
      en: 'Legacy Ubuntu LTS (ESM phase) shipping OpenSSL 1.1.1f and glibc 2.31. Stock packages cannot negotiate PQC TLS or SSH.',
      zh: '处于 ESM 阶段的老旧 Ubuntu LTS，自带 OpenSSL 1.1.1f 与 glibc 2.31，仓库默认包不支持后量子 TLS 或 SSH。',
    },
    gotcha: {
      en: 'Even if Cloudflare sits in front of an Ubuntu 20.04 origin and shows X25519MLKEM768 externally, the CDN-to-origin leg remains classical TLS.',
      zh: '即使站点前面套了 Cloudflare 边缘显示 X25519MLKEM768，回源到 Ubuntu 20.04 源站的链路依然是古典加密。',
    },
    upgradePath: {
      en: 'Plan migration to Ubuntu 26.04 LTS (OpenSSL 3.5 + OpenSSH 10.2), or front port 443 with Caddy 2.10+.',
      zh: '规划迁移至 Ubuntu 26.04 LTS（OpenSSL 3.5 + OpenSSH 10.2），或短期使用 Caddy 2.10+ 前置反代。',
    },
    verifyCommand: 'updatetls probe --target 127.0.0.1:443 --out ./focal-audit',
    generatorPreset: { os: 'ubuntu-2404', service: 'caddy' },
    distroRows: [
      { target: 'OpenSSL', version: '1.1.1f', status: 'unsupported', note: { en: 'Standard support ended; ESM only', zh: '常规支持已结束，无 ML-KEM' } },
      { target: 'OpenSSH', version: '8.2p1', status: 'unsupported', note: { en: 'Classical KEX only', zh: '仅古典密钥交换' } },
    ],
    evidence: { source: 'Ubuntu Release Cycle', url: 'https://ubuntu.com/about/release-cycle', verifiedAt: '2026-12-09' },
  },
  {
    slug: 'ubuntu-24-04',
    name: 'Ubuntu 24.04 LTS (Noble)',
    category: 'distro',
    status: 'unsupported',
    minPqcVersion: 'N/A (OpenSSL 3.0.13)',
    defaultEnabledVersion: 'Not in stock repo',
    capabilities: { mlKemTls: 'Unsupported in stock', mlDsaSig: 'Unsupported', x509MlDsa: 'Unsupported', mtcSupport: 'Unsupported' },
    summary: {
      en: 'Currently the most common cloud VPS OS, but stock OpenSSL 3.0.13 predates FIPS 203 ML-KEM. Stock Nginx and Apache cannot negotiate X25519MLKEM768.',
      zh: '当前云主机存量最大的 LTS 发行版，但自带 OpenSSL 3.0.13 早于 FIPS 203 标准，默认 Nginx/Apache 无法协商 X25519MLKEM768。',
    },
    gotcha: {
      en: 'Copying `ssl_ecdh_curve X25519MLKEM768;` from online blogs onto Ubuntu 24.04 causes `nginx -t` to fail immediately.',
      zh: '直接抄网上的 `ssl_ecdh_curve X25519MLKEM768;` 到 Ubuntu 24.04 的 Nginx 配置中会立刻导致 `nginx -t` 报错失败。',
    },
    upgradePath: {
      en: 'Upgrade to Ubuntu 26.04 LTS when ready, or deploy Caddy 2.10+ (Go 1.24+ static binary) in front of local apps without replacing OS OpenSSL.',
      zh: '条件允许时升级至 Ubuntu 26.04 LTS；如需零系统升级过渡，可用 Caddy 2.10+ 静态二进制接管 443 端口。',
    },
    verifyCommand: 'openssl version && updatetls probe --target 127.0.0.1:443',
    generatorPreset: { os: 'ubuntu-2404', service: 'nginx' },
    distroRows: [
      { target: 'OpenSSL', version: '3.0.13', status: 'unsupported', note: { en: 'No native ML-KEM', zh: '无原生 ML-KEM' } },
      { target: 'OpenSSH', version: '9.6p1', status: 'partial', note: { en: 'sntrup761 only, not NIST ML-KEM', zh: '仅 sntrup761，非 NIST ML-KEM' } },
      { target: 'Caddy (Official Repo)', version: '2.10+ (Go 1.24+)', status: 'default', note: { en: 'Works independently of OpenSSL 3.0', zh: '不依赖系统 OpenSSL 3.0，开箱支持' } },
    ],
    evidence: { source: 'Ubuntu Noble Package Archive', url: 'https://packages.ubuntu.com/noble/openssl', verifiedAt: '2026-12-09' },
  },
  {
    slug: 'ubuntu-26-04',
    name: 'Ubuntu 26.04 LTS',
    category: 'distro',
    status: 'default',
    minPqcVersion: '26.04',
    defaultEnabledVersion: '26.04 (OpenSSL 3.5 + OpenSSH 10.2)',
    capabilities: { mlKemTls: 'Default (X25519MLKEM768)', mlDsaSig: 'OpenSSL 3.5', x509MlDsa: 'OpenSSL 3.5', mtcSupport: 'Not yet verified' },
    summary: {
      en: 'Modern Ubuntu LTS with native OpenSSL 3.5 and OpenSSH 10.2 enabling hybrid ML-KEM key exchange across the default system stack.',
      zh: '新一代 Ubuntu LTS，默认搭载 OpenSSL 3.5 与 OpenSSH 10.2，全系统默认栈开箱支持混合 ML-KEM。',
    },
    gotcha: {
      en: 'In-place `do-release-upgrade` preserves old `/etc/nginx` and `/etc/ssh/sshd_config` files that may still pin classical-only curves.',
      zh: '通过 `do-release-upgrade` 就地升级会保留旧 `/etc/nginx` 与 `/etc/ssh/sshd_config`，其中的旧曲线锁定会继续屏蔽 ML-KEM。',
    },
    upgradePath: {
      en: 'Run `updatetls probe` right after upgrading to verify live listening endpoints negotiate X25519MLKEM768.',
      zh: '升级后立即用 `updatetls probe` 实测监听端口，确认从“库支持”真正变为“实测协商”。',
    },
    verifyCommand: 'openssl version && ssh -Q kex | grep mlkem',
    generatorPreset: { os: 'ubuntu-2604', service: 'nginx' },
    distroRows: [
      { target: 'OpenSSL', version: '3.5.x', status: 'default', note: { en: 'FIPS 203/204/205 native', zh: '原生支持 FIPS 203/204/205' } },
      { target: 'OpenSSH', version: '10.2p1', status: 'default', note: { en: 'mlkem768x25519-sha256 default', zh: '默认优先 mlkem768x25519-sha256' } },
    ],
    evidence: { source: 'Ubuntu Releases', url: 'https://releases.ubuntu.com/', verifiedAt: '2026-12-09' },
  },
  {
    slug: 'rhel-10',
    name: 'RHEL 10 / AlmaLinux 10 / Rocky 10',
    category: 'distro',
    status: 'default',
    minPqcVersion: '10.0',
    defaultEnabledVersion: '10.0 (crypto-policies)',
    capabilities: { mlKemTls: 'Default (via crypto-policies)', mlDsaSig: 'OpenSSL 3.5', x509MlDsa: 'OpenSSL 3.5', mtcSupport: 'Not yet verified' },
    summary: {
      en: 'Enterprise Linux 10 generation integrating OpenSSL 3.5 and OpenSSH 9.9+/10 with centralized `update-crypto-policies` governance.',
      zh: 'EL10 企业级发行版家族，集成 OpenSSL 3.5 与 OpenSSH 9.9+/10，并通过 `update-crypto-policies` 统一治理。',
    },
    gotcha: {
      en: 'Enabling strict `FIPS` crypto-policy may alter hybrid group availability depending on minor point release FIPS validation status.',
      zh: '切换至严格 `FIPS` 策略时，部分次版本可能影响非 FIPS 认证混合组的默认协商，需以实测为准。',
    },
    upgradePath: {
      en: 'Inspect `update-crypto-policies --show` and verify live TLS endpoints directly with `updatetls probe`.',
      zh: '先核查 `update-crypto-policies --show`，再对真实业务端口运行 `updatetls probe` 验证。',
    },
    verifyCommand: 'update-crypto-policies --show && openssl list -kem-algorithms | grep -i ML-KEM',
    generatorPreset: { os: 'rhel-10', service: 'nginx' },
    distroRows: [
      { target: 'OpenSSL', version: '3.5.x', status: 'default', note: { en: 'Governed by /etc/crypto-policies', zh: '受 /etc/crypto-policies 统一控制' } },
      { target: 'OpenSSH', version: '9.9p1+', status: 'default', note: { en: 'ML-KEM-768 KEX supported', zh: '支持 ML-KEM-768 密钥交换' } },
    ],
    evidence: { source: 'Red Hat Documentation', url: 'https://docs.redhat.com/', verifiedAt: '2026-12-06' },
  },
  {
    slug: 'openssl-3-5',
    name: 'OpenSSL 3.5 LTS',
    category: 'library',
    status: 'default',
    minPqcVersion: '3.5.0',
    defaultEnabledVersion: '3.5.0',
    capabilities: { mlKemTls: 'Default (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024)', mlDsaSig: 'ML-DSA-44/65/87 + SLH-DSA', x509MlDsa: 'Supported', mtcSupport: 'Not yet verified' },
    summary: {
      en: 'The landmark OpenSSL LTS release bringing native FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA) into the default provider.',
      zh: '里程碑式 OpenSSL LTS 版本，在默认 provider 中原生实现 FIPS 203 (ML-KEM)、FIPS 204 (ML-DSA) 与 FIPS 205 (SLH-DSA)。',
    },
    gotcha: {
      en: 'Having OpenSSL 3.5 installed does NOT guarantee services use it: OpenLiteSpeed bundles BoringSSL, Go uses stdlib, and explicit `SSL_CTX_set1_groups_list` overrides defaults.',
      zh: '系统装了 OpenSSL 3.5 不等于业务已生效：OpenLiteSpeed 自带 BoringSSL、Go 用标准库、且显式曲线配置会覆盖默认组。',
    },
    upgradePath: {
      en: 'Verify `ldd` linkage of each daemon and test live TLS handshakes.',
      zh: '逐个核对业务进程的动态库链接，并通过真实握手验证协商结果。',
    },
    verifyCommand: 'openssl version && openssl list -kem-algorithms | grep -i ML-KEM',
    distroRows: [
      { target: 'Debian 13 / Ubuntu 26.04 / RHEL 10', version: '3.5.x', status: 'default', note: { en: 'Stock default system library', zh: '官方源默认系统库' } },
      { target: 'Ubuntu 24.04 / Debian 12', version: '3.0.x', status: 'unsupported', note: { en: 'No native ML-KEM', zh: '无原生 ML-KEM' } },
    ],
    evidence: { source: 'OpenSSL 3.5 Release Notes', url: 'https://openssl-library.org/news/openssl-3.5-notes/', verifiedAt: '2026-12-01' },
  },
  {
    slug: 'go-1-27',
    name: 'Go 1.27 (crypto/tls + crypto/mldsa)',
    category: 'runtime-db',
    status: 'default',
    minPqcVersion: '1.24 (ML-KEM) · 1.27 (ML-DSA)',
    defaultEnabledVersion: '1.27.0 (Pure Go, CGO_ENABLED=0)',
    capabilities: { mlKemTls: 'Default (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024)', mlDsaSig: 'crypto/mldsa (44/65/87)', x509MlDsa: 'crypto/x509 ML-DSA', mtcSupport: 'Not yet verified (separate from X.509 ML-DSA)' },
    summary: {
      en: 'Pure-Go standard library combining FIPS 203 ML-KEM hybrid TLS groups and Go 1.27’s new `crypto/mldsa` X.509 & TLS 1.3 signature support with zero CGO.',
      zh: '纯 Go 零 CGO 标准库，集齐 FIPS 203 全部主流混合 ML-KEM 组以及 Go 1.27 新增的 `crypto/mldsa` X.509 与 TLS 1.3 签名支持。',
    },
    gotcha: {
      en: 'Setting custom `tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}` disables Go’s built-in ML-KEM defaults. Also note: X.509 ML-DSA support is distinct from Let’s Encrypt MTC acquisition.',
      zh: '手动设置 `CurvePreferences` 为仅古典曲线会关闭默认 ML-KEM；另外需区分 X.509 ML-DSA 与 Let’s Encrypt MTC 生态格式。',
    },
    upgradePath: {
      en: 'Rebuild Go services with Go 1.27 and keep `CurvePreferences` unset (or include `tls.X25519MLKEM768` first).',
      zh: '使用 Go 1.27 重新编译服务并保持默认曲线顺序（或将 `tls.X25519MLKEM768` 放首位）。',
    },
    verifyCommand: 'go version && go version -m ./your-binary | head -n 3',
    distroRows: [
      { target: 'Static Linux Builds (amd64/arm64)', version: 'Go 1.27.x', status: 'default', note: { en: 'Runs on Rocky 8 / Ubuntu 20.04 / Debian 11–13', zh: '零 glibc 依赖，通吃老旧与新版 Linux' } },
    ],
    evidence: { source: 'Go 1.27 Release Notes', url: 'https://go.dev/doc/go1.27', verifiedAt: '2026-12-09' },
  },
  {
    slug: 'aws-lc',
    name: 'AWS-LC',
    category: 'library',
    status: 'default',
    minPqcVersion: '1.38.0',
    defaultEnabledVersion: '1.46.0+',
    capabilities: { mlKemTls: 'X25519MLKEM768, SecP256r1MLKEM768', mlDsaSig: 'ML-DSA-44/65/87', x509MlDsa: 'Supported', mtcSupport: 'Not yet verified' },
    summary: {
      en: 'AWS’s general-purpose cryptographic library powering CloudFront, ALB, and Rustls’s default `aws-lc-rs` backend.',
      zh: 'AWS 主导的现代密码库，是 CloudFront、ALB 以及 Rustls 默认 `aws-lc-rs` 后端的底层实现。',
    },
    gotcha: {
      en: 'Cross-compiling `aws-lc-sys` to `aarch64-unknown-linux-musl` requires careful musl C toolchain setup (`cross` container recommended) and avoiding `opt-level="s/z"` bugs.',
      zh: '交叉编译 `aws-lc-sys` 到 `aarch64-unknown-linux-musl` 易遇到 linker/头文件坑，建议用 `cross` 并避免 `opt-level="s/z"`。',
    },
    upgradePath: {
      en: 'Keep `aws-lc-rs` updated and avoid forcing legacy `ring` provider in Rustls.',
      zh: '保持 `aws-lc-rs` 更新，避免在 Rustls 中切回不支持 ML-KEM 的 `ring`。',
    },
    verifyCommand: 'cargo tree | grep -E "rustls|aws-lc"',
    distroRows: [
      { target: 'crates.io (aws-lc-rs)', version: '1.12+', status: 'default', note: { en: 'Default Rustls PQC provider', zh: 'Rustls 默认 PQC 提供者' } },
    ],
    evidence: { source: 'AWS-LC Releases', url: 'https://github.com/aws/aws-lc', verifiedAt: '2026-12-01' },
  },
  {
    slug: 'rustls',
    name: 'Rustls',
    category: 'library',
    status: 'default',
    minPqcVersion: '0.23.22',
    defaultEnabledVersion: '0.23.27 (with aws-lc-rs)',
    capabilities: { mlKemTls: 'Default (X25519MLKEM768)', mlDsaSig: 'Via provider', x509MlDsa: 'Experimental', mtcSupport: 'Not yet verified' },
    summary: {
      en: 'Memory-safe TLS implementation in Rust enabling X25519MLKEM768 by default since 0.23.27 when paired with `aws-lc-rs`.',
      zh: 'Rust 内存安全 TLS 协议栈，自 0.23.27 起搭配 `aws-lc-rs` 默认启用 X25519MLKEM768。',
    },
    gotcha: {
      en: 'Disabling default features and selecting `ring` silently removes ML-KEM support with zero compiler warning.',
      zh: '在 Cargo.toml 里关闭默认特性改用 `ring` 会静默失去 ML-KEM 支持，且编译期无任何警告。',
    },
    upgradePath: {
      en: 'Audit Cargo.lock for `rustls >= 0.23.27` + `aws-lc-rs` and verify live endpoint negotiation.',
      zh: '核查 Cargo.lock 确保使用 `rustls >= 0.23.27` + `aws-lc-rs` 并实测协商结果。',
    },
    verifyCommand: 'cargo tree -p rustls',
    distroRows: [
      { target: 'rustls + aws-lc-rs', version: '0.23.27+', status: 'default', note: { en: 'X25519MLKEM768 preferred', zh: '默认优先 X25519MLKEM768' } },
      { target: 'rustls + ring', version: '0.17.x', status: 'unsupported', note: { en: 'Classical curves only', zh: '仅古典曲线' } },
    ],
    evidence: { source: 'Rustls Repository', url: 'https://github.com/rustls/rustls', verifiedAt: '2026-12-03' },
  },
  {
    slug: 'nginx',
    name: 'Nginx',
    category: 'webserver',
    status: 'capable',
    minPqcVersion: 'Linked OpenSSL >= 3.5.0',
    defaultEnabledVersion: 'Depends on OS OpenSSL & config',
    capabilities: { mlKemTls: 'Via OpenSSL 3.5+', mlDsaSig: 'Via OpenSSL 3.5+', x509MlDsa: 'Via OpenSSL 3.5+', mtcSupport: 'Not yet verified' },
    summary: {
      en: 'Nginx inherits post-quantum TLS directly from its linked OpenSSL build — making `nginx -V` and `ssl_ecdh_curve` audits mandatory.',
      zh: 'Nginx 的后量子能力完全取决于实际链接的 OpenSSL 版本，因此 `nginx -V` 与 `ssl_ecdh_curve` 排查缺一不可。',
    },
    gotcha: {
      en: '1) Legacy `ssl_ecdh_curve X25519:secp384r1;` blocks ML-KEM even on Debian 13; 2) Pasting `X25519MLKEM768` on Ubuntu 24.04 breaks `nginx -t`. Always verify syntax before reloading.',
      zh: '1) 旧加固配置 `ssl_ecdh_curve X25519:secp384r1;` 会在 Debian 13 上屏蔽 ML-KEM；2) 在 Ubuntu 24.04 上写 `X25519MLKEM768` 会让 `nginx -t` 报错。重载前务必先做语法校验。',
    },
    upgradePath: {
      en: 'Run `nginx -V` to confirm OpenSSL 3.5+, update `ssl_ecdh_curve` with classical fallback, log `$ssl_curve`, and run `nginx -t` before reloading.',
      zh: '先用 `nginx -V` 确认 OpenSSL 3.5+，配置带古典回退的 `ssl_ecdh_curve` 与 `$ssl_curve` 日志，经 `nginx -t` 校验后再手动重载。',
    },
    verifyCommand: 'nginx -V 2>&1 | grep -oE "OpenSSL [0-9.a-z-]+" && sudo nginx -t',
    generatorPreset: { os: 'debian-13', service: 'nginx' },
    distroRows: [
      { target: 'Debian 13 / Ubuntu 26.04', version: 'OpenSSL 3.5', status: 'default', note: { en: 'Works unless ssl_ecdh_curve overrides it', zh: '不被旧指令覆盖时即生效' } },
      { target: 'Ubuntu 24.04 / Debian 12', version: 'OpenSSL 3.0', status: 'unsupported', note: { en: 'Cannot negotiate ML-KEM in stock package', zh: '仓库默认包不支持 ML-KEM' } },
    ],
    evidence: { source: 'Nginx ngx_http_ssl_module', url: 'https://nginx.org/en/docs/http/ngx_http_ssl_module.html', verifiedAt: '2026-12-05' },
  },
  {
    slug: 'caddy',
    name: 'Caddy',
    category: 'webserver',
    status: 'default',
    minPqcVersion: '2.9.1 (Go 1.24 build)',
    defaultEnabledVersion: '2.10+ (Go 1.24–1.27)',
    capabilities: { mlKemTls: 'Default (Go crypto/tls)', mlDsaSig: 'Go 1.27 builds', x509MlDsa: 'Go 1.27 builds', mtcSupport: 'Tracking LE ACME MTC' },
    summary: {
      en: 'Fastest zero-OS-upgrade path to post-quantum HTTPS on Rocky 8, Ubuntu 20.04/24.04, and Debian 11/12 because Caddy relies on Go’s built-in crypto/tls.',
      zh: '在 Rocky 8、Ubuntu 20.04/24.04、Debian 11/12 上无需升级系统即可启用后量子 HTTPS 的最快方案（直接复用 Go 标准库 TLS）。',
    },
    gotcha: {
      en: 'Older distro repo packages (like Ubuntu 24.04 Universe Caddy 2.6) were built with Go 1.22. Always verify the Go compiler version embedded in the binary.',
      zh: '部分发行版仓库自带的旧版 Caddy（如 Ubuntu 24.04 的 2.6）是用 Go 1.22 编译的，务必核对二进制内嵌 Go 版本。',
    },
    upgradePath: {
      en: 'Install official Caddy 2.10+ and avoid pinning classical-only curves in Caddyfile.',
      zh: '安装官方 Caddy 2.10+ 并避免在 Caddyfile 中写死仅古典曲线。',
    },
    verifyCommand: 'caddy version && go version -m "$(which caddy)" | head -n 3',
    generatorPreset: { os: 'ubuntu-2404', service: 'caddy' },
    distroRows: [
      { target: 'Official Caddy Repo', version: '2.10+ (Go 1.24+)', status: 'default', note: { en: 'X25519MLKEM768 out of the box', zh: '开箱协商 X25519MLKEM768' } },
      { target: 'Ubuntu 24.04 Universe', version: '2.6.2 (Go 1.22)', status: 'unsupported', note: { en: 'Replace with official repo binary', zh: '需替换为官方源版本' } },
    ],
    evidence: { source: 'Caddy Releases', url: 'https://github.com/caddyserver/caddy/releases', verifiedAt: '2026-12-01' },
  },
  {
    slug: 'openlitespeed',
    name: 'OpenLiteSpeed',
    category: 'webserver',
    status: 'partial',
    minPqcVersion: '1.8.3+ (Bundled BoringSSL)',
    defaultEnabledVersion: '1.8.4+',
    capabilities: { mlKemTls: 'Via bundled BoringSSL', mlDsaSig: 'Depends on BoringSSL build', x509MlDsa: 'Depends on build', mtcSupport: 'Not yet verified' },
    summary: {
      en: 'Statically bundles its own BoringSSL build — completely independent of host OpenSSL upgrades.',
      zh: '静态内嵌私有 BoringSSL，与宿主机系统 OpenSSL 版本完全无关。',
    },
    gotcha: {
      en: 'Upgrading a host to Debian 13 / OpenSSL 3.5 has zero effect on OpenLiteSpeed. Always verify its actual port 443 negotiation live.',
      zh: '把系统升级到 Debian 13 / OpenSSL 3.5 对 OpenLiteSpeed 毫无影响，必须对 443 端口执行实测握手。',
    },
    upgradePath: {
      en: 'Upgrade OpenLiteSpeed directly from LiteSpeed’s official repo to >= 1.8.4 and verify with `updatetls probe --target`.',
      zh: '直接从官方源升级 OpenLiteSpeed 至 >= 1.8.4，并用 `updatetls probe --target` 实测确认。',
    },
    verifyCommand: '/usr/local/lsws/bin/openlitespeed -v && updatetls probe --target 127.0.0.1:443',
    generatorPreset: { os: 'debian-13', service: 'openlitespeed' },
    distroRows: [
      { target: 'LiteSpeed Official Repo', version: '1.8.4+', status: 'capable', note: { en: 'Verify live 0x11EC negotiation', zh: '请实测确认 0x11EC 协商生效' } },
      { target: '1.7.x / 1.8.1', version: 'Older BoringSSL', status: 'unsupported', note: { en: 'Predates standardized ML-KEM', zh: '早于标准化 ML-KEM 码点' } },
    ],
    evidence: { source: 'OpenLiteSpeed Release Log', url: 'https://openlitespeed.org/release-log/', verifiedAt: '2026-12-04' },
  },
  {
    slug: 'openssh',
    name: 'OpenSSH',
    category: 'ssh-proxy',
    status: 'default',
    minPqcVersion: '9.9',
    defaultEnabledVersion: '10.0 (mlkem768x25519-sha256 default)',
    capabilities: { mlKemTls: 'SSH KEX: mlkem768x25519-sha256', mlDsaSig: 'Pending IETF PQ host keys', x509MlDsa: 'N/A', mtcSupport: 'N/A' },
    summary: {
      en: 'OpenSSH 10.0 made NIST ML-KEM-768 hybrid key exchange (`mlkem768x25519-sha256`) the default for SSH session confidentiality.',
      zh: 'OpenSSH 10.0 将 NIST ML-KEM-768 混合密钥交换（`mlkem768x25519-sha256`）设为默认算法，直接防 HNDL 窃听。',
    },
    gotcha: {
      en: '1) `ssh -Q kex` checks client capability, NOT `sshd` server runtime config; 2) CIS/Ansible hardening rules often pin `KexAlgorithms curve25519-sha256`, silently disabling ML-KEM. Keep an open admin session before reloading sshd!',
      zh: '1) `ssh -Q kex` 仅代表客户端能力，不等于 `sshd` 运行配置；2) CIS/Ansible 基线常写死古典 KEX 覆盖默认值；重载 sshd 前务必保持一个现有 SSH 会话防失联。',
    },
    upgradePath: {
      en: 'Check effective server config via `sudo sshd -T | grep -i kexalgorithms`, test syntax with `sudo sshd -t`, and keep an active session open.',
      zh: '使用 `sudo sshd -T | grep -i kexalgorithms` 核对服务端真实配置，改后先跑 `sudo sshd -t` 校验。',
    },
    verifyCommand: 'sudo sshd -T | grep -i "^kexalgorithms"',
    generatorPreset: { os: 'debian-13', service: 'openssh' },
    distroRows: [
      { target: 'Debian 13 / Ubuntu 26.04', version: '10.0p2 / 10.2p1', status: 'default', note: { en: 'ML-KEM-768 preferred by default', zh: '默认优先 ML-KEM-768' } },
      { target: 'Ubuntu 24.04 / Debian 12', version: '9.6p1 / 9.2p1', status: 'partial', note: { en: 'sntrup761 hybrid only', zh: '仅支持 sntrup761 非 NIST 混合' } },
    ],
    evidence: { source: 'OpenSSH 10.0 Release Notes', url: 'https://www.openssh.com/txt/release-10.0', verifiedAt: '2026-12-01' },
  },
  {
    slug: 'postgresql',
    name: 'PostgreSQL (TLS)',
    category: 'runtime-db',
    status: 'capable',
    minPqcVersion: '17+ (linked OpenSSL 3.5)',
    defaultEnabledVersion: 'Requires ssl_groups config & client libpq',
    capabilities: { mlKemTls: 'Via OpenSSL 3.5 + ssl_groups', mlDsaSig: 'Via OpenSSL 3.5', x509MlDsa: 'Via OpenSSL 3.5', mtcSupport: 'N/A' },
    summary: {
      en: 'PostgreSQL database TLS supports X25519MLKEM768 when both server and client driver (libpq / Go pgx) run on OpenSSL 3.5 or Go 1.24+.',
      zh: '当 PostgreSQL 服务端与客户端驱动（libpq / Go pgx）均运行在 OpenSSL 3.5 或 Go 1.24+ 时，数据库加密通道可协商 X25519MLKEM768。',
    },
    gotcha: {
      en: 'Even if PostgreSQL server runs on Debian 13, app containers using `python:3.12-bookworm` (OpenSSL 3.0) silently fall back to classical ECDHE.',
      zh: '即使数据库跑在 Debian 13，若应用容器仍使用 `python:3.12-bookworm`（OpenSSL 3.0），连接仍会静默回退到古典 ECDHE。',
    },
    upgradePath: {
      en: 'Confirm server `libssl` linkage, configure `ssl_min_protocol_version = TLSv1.3` and `ssl_groups`, and audit client container images.',
      zh: '核对服务端 `libssl` 链接，配置 `ssl_min_protocol_version` 与 `ssl_groups`，同时核查客户端容器基础镜像。',
    },
    verifyCommand: 'openssl s_client -starttls postgres -connect 127.0.0.1:5432 -groups X25519MLKEM768 -brief </dev/null',
    generatorPreset: { os: 'debian-13', service: 'postgresql' },
    distroRows: [
      { target: 'Debian 13 / Ubuntu 26.04', version: 'PG 17/18 + OpenSSL 3.5', status: 'capable', note: { en: 'Configure ssl_groups explicitly', zh: '需显式配置 ssl_groups 并核对客户端' } },
      { target: 'postgres:17-bookworm', version: 'OpenSSL 3.0', status: 'unsupported', note: { en: 'Rebase to trixie image', zh: '需迁移至 trixie 基础镜像' } },
    ],
    evidence: { source: 'PostgreSQL SSL Docs', url: 'https://www.postgresql.org/docs/current/runtime-config-connection.html', verifiedAt: '2026-12-03' },
  },
  {
    slug: 'haproxy',
    name: 'HAProxy',
    category: 'ssh-proxy',
    status: 'capable',
    minPqcVersion: '3.0+ (OpenSSL 3.5 or AWS-LC)',
    defaultEnabledVersion: '3.2 LTS (depends on TLS backend)',
    capabilities: { mlKemTls: 'Via OpenSSL 3.5 / AWS-LC', mlDsaSig: 'Via TLS backend', x509MlDsa: 'Via TLS backend', mtcSupport: 'Not yet verified' },
    summary: {
      en: 'High-performance L4/L7 load balancer supporting hybrid ML-KEM when linked against OpenSSL 3.5 or AWS-LC.',
      zh: '高性能四/七层负载均衡，链接 OpenSSL 3.5 或 AWS-LC 时即可在前端监听协商混合 ML-KEM。',
    },
    gotcha: {
      en: 'Setting `ssl-default-bind-curves X25519MLKEM768` on an OpenSSL 3.0 build fails `haproxy -c` config check.',
      zh: '在 OpenSSL 3.0 构建版本上写入 `X25519MLKEM768` 会导致 `haproxy -c` 配置检验失败。',
    },
    upgradePath: {
      en: 'Check `haproxy -vv` TLS backend first, configure curves with classical tail, and validate via `haproxy -c -f /etc/haproxy/haproxy.cfg`.',
      zh: '先用 `haproxy -vv` 核对 TLS 后端版本，配置带古典回退的曲线并通过 `haproxy -c` 预检。',
    },
    verifyCommand: 'haproxy -vv | grep -E "OpenSSL|AWS-LC" && haproxy -c -f /etc/haproxy/haproxy.cfg',
    generatorPreset: { os: 'debian-13', service: 'haproxy' },
    distroRows: [
      { target: 'Debian 13 / RHEL 10', version: '3.0+ / OpenSSL 3.5', status: 'default', note: { en: 'Inherits OpenSSL 3.5 hybrid groups', zh: '继承 OpenSSL 3.5 混合组' } },
      { target: 'Ubuntu 24.04', version: '2.8.5 / OpenSSL 3.0', status: 'unsupported', note: { en: 'Needs OpenSSL 3.5 / AWS-LC build', zh: '需 OpenSSL 3.5 或 AWS-LC 构建' } },
    ],
    evidence: { source: 'HAProxy Documentation', url: 'https://www.haproxy.org/', verifiedAt: '2026-12-01' },
  },
];

export function getMatrixItem(slug: string): MatrixItem | undefined {
  return MATRIX_ITEMS.find((i) => i.slug === slug);
}

export function categoryLabel(cat: MatrixCategory, lang: Lang): string {
  const map: Record<MatrixCategory, LocalizedText> = {
    distro: { en: 'Linux Distro', zh: 'Linux 发行版' },
    library: { en: 'Crypto Library', zh: '密码库' },
    webserver: { en: 'Web Server', zh: 'Web 服务器' },
    'ssh-proxy': { en: 'SSH & Proxy', zh: 'SSH 与代理' },
    'runtime-db': { en: 'Runtime & DB', zh: '运行时与数据库' },
  };
  return map[cat][lang];
}

export function statusLabel(st: MatrixStatus, lang: Lang): string {
  const map: Record<MatrixStatus, LocalizedText> = {
    default: { en: 'Default Enabled', zh: '默认已启用' },
    capable: { en: 'Capable (Check Config)', zh: '具备能力（需核对配置）' },
    partial: { en: 'Partial / Pre-NIST', zh: '部分支持 / 非标准混合' },
    unsupported: { en: 'Unsupported in Stock', zh: '仓库默认不支持' },
  };
  return map[st][lang];
}
