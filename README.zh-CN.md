<p align="right">
  <a href="./README.md">English</a> · <strong>简体中文</strong>
</p>

<p align="center">
  <a href="https://updatetls.com/zh/">
    <img src="./assets/readme/zh/screenshot-home.png" width="100%" alt="UpdateTLS v2.19.0 在线实时检测首页：输入任意域名 3 秒核验混合后量子 ML-KEM、Chrome 2027 停信风险与 100 天短周期证书状态。">
  </a>
</p>

<p align="center">
  <a href="https://updatetls.com/zh/"><strong>在线实时检测</strong></a> ·
  <a href="https://updatetls.com/zh/observatory/"><strong>1,500 站观测站</strong></a> ·
  <a href="https://updatetls.com/zh/reports/2026-12-14/"><strong>2026-12-14 专题报告</strong></a> ·
  <a href="https://updatetls.com/reports/pqc-report-2026-12-14.pdf"><strong>完整版 PDF</strong></a> ·
  <a href="https://updatetls.com/zh/docs/"><strong>知识库文档</strong></a>
</p>

---

**UpdateTLS**（`v2.19.0`，MIT 开源）是一套 100% 免费、免登录的 **后量子 TLS（PQC）与加密合规就绪度平台**，底层由单个 **Go 1.27.5 静态二进制（`CGO_ENABLED=0`）** 驱动。支持 **8 大协议公网实时探测**、**0 字节上传的离线主机/容器/Windows 审计**，并内置 64 项升级知识库与实测配置生成器，助力团队在 **2027 年 3 月 15 日** 100 天短周期证书强制生效前完成平滑过渡。

## 30 秒快速开始

在 Linux / macOS 服务器运行只读离线探针（自动校验 `SHA256SUMS`，不修改系统配置，**0 字节上传**）：

```bash
curl -fsSL https://updatetls.com/probe.sh | sh
```

或在终端直接探测公网域名 / 访问在线扫描工作台 **[updatetls.com/zh/](https://updatetls.com/zh/)**：

```bash
./updatetls scan --host cloudflare.com
./updatetls scan --host dns.google --protocol doq
./updatetls probe --out ./before-fix --redact
./updatetls diff ./before-fix/report.json ./after-fix/report.json
```

---

## 实测证据：全球 Top 1,000 与中国精选 500 站点对照

<p align="center">
  <a href="https://updatetls.com/zh/observatory/?dataset=cn">
    <img src="./assets/readme/zh/screenshot-observatory.png" width="100%" alt="UpdateTLS 全球与中国 TLS / 后量子观测站实拍：全球 Top 1,000 与国内直连中国精选 500 站点核心指标对照与全量分页明细浏览器。">
  </a>
</p>

<p align="center">
  <a href="https://updatetls.com/reports/pqc-report-2026-12-14.html">
    <img src="./assets/readme/zh/screenshot-report.png" width="100%" alt="UpdateTLS 2026年12月14日测试版本 PCafe 综合实测报告实拍：支持网页阅读、A4 分页视图与 PDF 导出。">
  </a>
</p>

全部 1,500 条真实握手记录均开放分页检索（支持 `30 / 60 / 120 / 200` 条/页与三色/国密筛选）及 JSON / CSV 原始数据下载：

- **可分发专题网页报告（2026年12月14日测试版本）**：[updatetls.com/zh/reports/2026-12-14/](https://updatetls.com/zh/reports/2026-12-14/)
- **全量分页明细浏览器**：[全球 Top 1,000](https://updatetls.com/zh/observatory/) · [中国精选 500（国内直连 + 国密 TLCP 1.1）](https://updatetls.com/zh/observatory/?dataset=cn)
- **PCafe 完整版综合报告（网页 / A4 视图 & PDF）**：[在线阅读 HTML](https://updatetls.com/reports/pqc-report-2026-12-14.html) · [下载 PDF](https://updatetls.com/reports/pqc-report-2026-12-14.pdf)
- **双周持续追踪排期**：`2026-12-14` → `2026-12-31` → `2027-01-15` → `2027-01-31` → `2027-02-15` → `2027-03-01` → `2027-03-15`

---

## 架构与隐私边界

<p align="center">
  <img src="./assets/readme/zh/architecture-privacy.svg" width="100%" alt="UpdateTLS 单文件静态 Go 引擎架构：离线主机探针（0 字节上传）、SSRF 防护 8 协议扫描与 9 个只读 MCP 工具。">
</p>

| 阶段 | 网络行为 | 数据上传 |
| :--- | :--- | :--- |
| **安装（`probe.sh` 或手工下载）** | 仅从 `github.com` / `updatetls.com` 拉取发行压缩包与 `SHA256SUMS` | 无 |
| **离线主机审计（`updatetls probe`）** | **零外联网络**；仅读取本机 OS/进程/配置文件，并按需探测 `127.0.0.1` / `[::1]` | **0 字节** |
| **公网实时扫描（`updatetls scan`）** | 直连用户指定的公网域名（Pinned IP + SSRF 防护） | 仅目标域名 |
| **浏览器审计工作台（`/audit/`、`/fleet/`）** | 100% 浏览器本地解析与 IndexedDB 存储，零第三方统计/字体外链 | **0 字节** |

---

## 核心能力一览（`v2.19.0`）

| 能力模块 | 核心检测项与输出产物 |
| :--- | :--- |
| **8 协议公网实时探测** | **HTTPS / TLS 1.3** 混合 ML-KEM（`X25519MLKEM768`、`SecP256r1MLKEM768`、`SecP384r1MLKEM1024`）、纯 `MLKEM1024`、ClientHello/HRR 报文体积对比、IPv4/IPv6 双栈、**HTTP/3 QUIC**、**DoT**（`853/tcp`）、**DoQ**（`853/udp`）、**SMTPS / SMTP STARTTLS / IMAPS / IMAP STARTTLS / POP3S** |
| **Chrome 2027 与 SC-081v3** | 基于内置 Chrome 根存储的真实 `VerifiedChains` + RFC 6962 SCT 约束校验，以及 CA/Browser Forum Ballot SC-081v3（`200d → 100d → 47d`）证书有效期就绪度评估 |
| **离线主机、容器与 Windows 审计** | 支持 Linux `/proc`、`dpkg`/`rpm`/`apk`、ELF `DT_NEEDED`、`os.OpenRoot` 路径安全配置解析（Nginx、OpenSSH、PostgreSQL、MySQL、Apache、Caddy、HAProxy）、Windows Schannel 注册表与 PE 静态检查、容器 tar 镜像扫描（`updatetls image-scan`），以及可选 **Tongsuo 8.5.0** 国密 TLCP 1.1 适配器 |
| **标准合规报告与离线 Diff** | 一键导出 `report.json`、**`cbom.cyclonedx.json`（默认 CycloneDX 1.7，兼容 `--cbom-spec 1.6`）**、`report.sarif.json`、`report.md` 及零外链离线 `report.html`；支持离线前后对比 `updatetls diff` 及 Trivy / CBOMkit / cdxgen CBOM 导入 |
| **知识库、配置生成与 MCP** | 64 项双语升级知识库（`updatetls check-version`）、24 OS × 10 服务实测配置生成引擎（含语法预检与回滚）、**9 个只读 MCP 工具**（`updatetls mcp`）、纯 Markdown `.md` 镜像与 `/llms.txt` |

**7 平台静态发布包（`CGO_ENABLED=0`，CI 校验 `0 NEEDED` 与 `GOAMD64=v1`）**：Linux（`amd64`、`arm64`、`loong64` — 覆盖 Rocky/Alma/RHEL 8–10、Ubuntu 20.04–26.04、Debian 11–13、Alpine、openEuler、银河麒麟、统信 UOS）、macOS（`arm64`、`amd64`）与 Windows 10 / 11 / Windows Server 2016–2025（`amd64`、`arm64`，NT `10.0+`）。旧版 NT `6.x` 系统（**Windows 7 / 8 / 8.1 / Windows Server 2008 R2 / 2012 / 2012 R2**）因 Go 1.27 PE 子系统硬要求（`MajorSubsystemVersion=10.0`）无法本地运行，建议通过公网/外部节点使用 `updatetls scan` 远程评估。

---

## 供应链安全校验（SLSA + SHA-256）

每次 GitHub Release 均附带 `SHA256SUMS` 与 **GitHub SLSA Build Provenance Attestations**（`actions/attest-build-provenance@v2`），离线/隔离环境建议先在跳板机校验后再拷贝：

```bash
VER="v2.19.0"
ARCH="$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/;s/loongarch64/loong64/')"

curl -fsSLO "https://github.com/web-casa/updatetls/releases/download/${VER}/updatetls_${VER}_linux_${ARCH}.tar.gz"
curl -fsSLO "https://github.com/web-casa/updatetls/releases/download/${VER}/SHA256SUMS"

# 步骤 1（可选，需安装 GitHub CLI）：校验 SLSA 构建来源证明
gh attestation verify "updatetls_${VER}_linux_${ARCH}.tar.gz" --repo web-casa/updatetls
gh attestation verify SHA256SUMS --repo web-casa/updatetls

# 步骤 2：解压前校验 SHA-256 摘要
grep "updatetls_${VER}_linux_${ARCH}.tar.gz" SHA256SUMS | sha256sum -c -
tar -xzf "updatetls_${VER}_linux_${ARCH}.tar.gz" updatetls
./updatetls version
```

---

## 进阶用法与源码构建

```bash
# 指定本机环回端口进行多协议加密验证
./updatetls probe \
  --target 'https://127.0.0.1:443?sni=api.example.com' \
  --target 'ssh://127.0.0.1:22' \
  --target 'postgres://127.0.0.1:5432?mode=auto' \
  --out ./before-fix --redact

# 启动面向 AI 助手的本地只读 MCP 服务
./updatetls mcp
```

<details>
<summary><strong>从源码构建（Go 探测引擎 + Astro 7 / Starlight 双语 Web 工作台）</strong></summary>

```bash
# 构建全 7 平台静态发布归档
VERSION=v2.19.0 ./scripts/build-release.sh

# 运行 Go 引擎测试套件
cd engine && go vet ./... && go test -race ./...

# 本地运行 Astro 7 + Starlight 双语工作台
pnpm install
pnpm test:unit && pnpm check && pnpm build
```

</details>

## 开源协议

[MIT](./LICENSE)
