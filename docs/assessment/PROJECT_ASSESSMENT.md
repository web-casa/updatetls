# UpdateTLS 项目全面现状盘点与技术架构评估报告

> **盘点日期**：2026-12-10（UTC+8）  
> **盘点基线**：Git Commit `3cb4d9b` · Tag **`v2.5.0`**（`main` 分支，工作区干净）  
> **盘点方式**：基于本地仓库实际源代码、配置、数据文件、`go test -cover` 实测、静态构建产物及 Git 提交历史的只读核查（未修改任何业务代码，未凭空估算未测量指标）。

---

## 1. 项目基本信息

### 1.1 基本档案

| 字段 | 实际状态 |
|---|---|
| **项目名称** | **UpdateTLS**（GitHub：`web-casa/updatetls`） |
| **规划域名** | `https://updatetls.dev`（定义于 `astro.config.mjs` 与 `.env.example`；当前仅完成本地构建与预览，尚未公网正式上线） |
| **当前版本** | **`v2.5.0`**（CLI 二进制版本与 Git Tag；注：`package.json` 中 `version` 仍为 `0.1.0`） |
| **开发阶段** | 已完成 Phase 1.1 → Phase 4 全部主线开发，历经 1 轮 Pi Review、3 轮 Codex 独立只读审查及 12 个 Linux 发行版 + macOS 14 真机对抗验证，处于 **公开发布前收敛阶段（Pre-Launch Hardening）** |
| **项目定位** | **开源、免登录、零遥测的密码学安全检测与后量子（PQC）迁移平台**（覆盖在线 TLS/QUIC 检测、Chrome 2027 信任路径校验、52 项兼容知识库、TLSRef 风格配置生成器、跨平台静态 Go 离线主机/容器探针、浏览器本地报告/Fleet 聚合工作台与只读 MCP Server） |
| **目标用户** | Linux 运维/SRE、后端与基础设施工程师、中小企业与 MSP 团队、需要离线密评/PQC 盘点的政企及合规团队、AI Coding/Ops Agent（通过 MCP/Skill） |
| **核心价值** | 用一套统一 `CGO_ENABLED=0` Go 1.27 静态引擎 + 零上传浏览器工作台，打通 **Detect（在线/离线/容器实测）→ Understand（兼容知识库）→ Upgrade（防炸机配置 Diff）→ Verify（实测握手 & Before/After Diff）→ Report（CycloneDX 1.7 CBOM / Fleet 汇总 / MCP）** 闭环 |

### 1.2 技术栈与精确版本

| 层级 | 组件 / 工具 | 实际版本（来源文件） |
|---|---|---|
| **后端与探测引擎** | Go (`GOTOOLCHAIN`) | `go1.27.0`（`engine/go.mod`：`go 1.27.0`） |
| **QUIC / HTTP/3** | `github.com/quic-go/quic-go` | `v0.66.0`（`engine/go.mod`） |
| **Go 间接依赖** | `golang.org/x/crypto` / `x/net` / `x/sys` | `v0.54.0` / `v0.56.0` / `v0.47.0`（仅随 `quic-go` 引入，无其他第三方 Go 库） |
| **Web 框架** | Astro + Node SSR 适配器 | `astro@7.4.14` + `@astrojs/node@11.1.15`（`output: 'server'`, `standalone`） |
| **CSS / 图标** | Tailwind CSS v4 + Lucide Static | `tailwindcss@4.3.5` + `@tailwindcss/vite@4.3.5` + `lucide-static@1.89.0` |
| **Node / 包管理** | Node.js + pnpm + TypeScript | Node `24`（CI/Dockerfile）、`pnpm@10.34.9`、`typescript@5.9.3`、`@astrojs/check@0.9.12` |
| **数据库 / 认证** | 无后端数据库 / 无用户登录 | 浏览器本地 `IndexedDB`（`updatetls_local_reports_v1`）；公网扫描缓存与限流均为 Node 进程内 `Map` |

### 1.3 开源许可证与第三方依赖许可证

- **项目自身许可证**：`MIT License`（`LICENSE`，Copyright (c) 2026 Web.Casa / UpdateTLS Contributors）。
- **直接 npm 依赖许可证**（均来自 `node_modules/*/package.json` 实查）：
  - `astro@7.4.14`、`@astrojs/node@11.1.15`、`tailwindcss@4.3.5`、`@tailwindcss/vite@4.3.5`、`@astrojs/check@0.9.12`、`@types/node@26.6.11`：**MIT**
  - `lucide-static@1.89.0`：**ISC**
  - `typescript@5.9.3`：**Apache-2.0**
- **Go 依赖许可证**：
  - `github.com/quic-go/quic-go@v0.66.0`：**MIT**
  - `golang.org/x/{crypto,net,sys}`：**BSD-3-Clause**
- **内置数据来源许可证**：
  - Chrome Root Store (`root_store.textproto` / PEM 快照)：Chromium **BSD-3-Clause**
  - 可选 CGO 适配器（默认不编译、不分发）：Tongsuo（**Apache-2.0**），仅在用户本地执行 `scripts/build-tongsuo.sh` 时动态链接。
- **许可证风险结论**：默认构建产物与 Web 端**无任何 GPL/AGPL 依赖**，可自由 MIT 分发；仅需在文档中保留 Chromium Root Store 与 TLSRef 规则灵感的致谢声明。

### 1.4 当前部署架构、运行环境与资源需求

- **Web 在线服务架构**：单容器/单节点 Node 24（Astro SSR `standalone`）通过 `child_process.execFile` 调用同容器内静态二进制 `/app/bin/updatetls scan --host <target> --timeout 12`。
  - **已发现的 `Dockerfile` 阻塞缺陷**：`Dockerfile` Stage 2（第 15–17 行）仅 `COPY astro.config.mjs tsconfig.json ./` 与 `COPY src ./src`，**漏掉了 `COPY data ./data`**，由于 `src/` 直接静态导入 `../../data/*.json`，当前直接执行 `docker build` 会在 `pnpm build` 阶段报错（见第 11 节）。
- **离线 CLI 运行环境**：`CGO_ENABLED=0` 静态单二进制（Linux `amd64` 编译时指定 `GOAMD64=v1`，`readelf -d` 校验 `0 NEEDED`、`0 PT_INTERP`），实测可在 **Debian 11/12/13、Ubuntu 20.04/24.04/26.04、Rocky Linux 8/9/10、Fedora 44、openSUSE Leap 16.0、Arch Linux、Alpine 3.21/3.24、openEuler 25.03、Devuan 5（SysVinit）及 macOS 14** 零依赖离线运行。
- **资源需求**：
  - 离线 CLI 二进制大小（未压缩 `bin/updatetls`）：`8.7 MB`；四平台 `.tar.gz` 压缩包：`3.5 MB – 4.0 MB`。
  - 在线 Web 服务最小内存/CPU 需求：**未测量**（无压测数据；进程内并发槽硬上限为 `MAX_CONCURRENT_SCANS = 8`）。

### 1.5 项目目录结构与核心模块职责

```text
updatetls/
├── data/                           # 单仓数据源：52 项兼容矩阵、4 套 TLSRef 策略、8 项标准里程碑
│   ├── pqc-matrix.json
│   ├── tls-policies.json
│   └── standards.json
├── engine/                         # 统一 Go 1.27 引擎（在线/离线/容器/TLCP/MCP 共用单二进制）
│   ├── cmd/updatetls/main.go       # CLI 入口（probe/diff/scan/tlcp-probe/image-scan/fleet-summary/mcp/version）
│   └── pkg/
│       ├── probe/                  # 在线 TLS+QUIC 扫描、SSRF 防护、Chrome Root Store v45 校验、离线主机编排
│       │   └── chromeroots/        # 内嵌 Chrome Root Store v45 PEM (95 anchors) + constraints.json (44 constrained)
│       ├── host/                   # Linux /proc 监听/进程/maps 发现、ELF DT_NEEDED/.rodata/Go buildinfo 检查
│       │   └── cfgparse/           # os.OpenRoot 安全静态配置解析器（Nginx / OpenSSH / PostgreSQL）
│       ├── wire/                   # 本地回环协议实测（TLS 1.3、SSH KEXINIT、PostgreSQL sslrequest/direct ALPN）
│       ├── report/                 # 报告结构、脱敏、CycloneDX 1.7/1.6 CBOM、Before/After Diff、Fleet 聚合、原子落盘
│       ├── tlcp/                   # GB/T 38636 TLCP 1.1 纯 Go 线缆探测 + 可选 CGO/Tongsuo NTLS 适配器
│       ├── container/              # 零 Docker 依赖的 Docker save / OCI tar 镜像密码资产扫描器
│       └── mcp/                    # 严格只读 JSON-RPC 2.0 stdio MCP Server（8 工具 + 内嵌 data/*.json 副本）
├── skills/updatetls/SKILL.md       # 面向 Claude Code / Codex / Antigravity 的官方 Agent Skill
├── scripts/                        # 四平台静态发布、Tongsuo CGO 构建、Chrome Root 更新、数据一致性校验脚本
├── src/                            # Astro 7 + Tailwind CSS v4 中英双语 SSR Web 应用（44 文件）
│   ├── data/                       # configRecipes.ts（840 组合配方引擎）、pqcMatrixBilingual.ts
│   ├── lib/                        # goBridge.ts、scanGate.ts、projectDepAudit.ts、safeJson.ts
│   ├── middleware.ts               # 安全响应头（CSP / XFO / nosniff）与缓存控制
│   └── pages/                      # /[lang]/* 11 组双语功能页 + /api/* + /feeds/* + /sitemap* + /llms.txt
├── tests/ovh-pve/                  # Proxmox VE 12 发行版真实 LXC 容器对抗测试脚本
└── .github/workflows/              # ci.yml（7 Job）与 release.yml（4 平台静态包 + SLSA 证明）
```

### 1.6 Git 仓库状态与近期里程碑

- **当前状态**：`main` 分支与 `origin/main` 同步（HEAD `3cb4d9b`），最新 Tag `v2.5.0`。
- **最近版本演进**：
  - `v2.0.0` (`1436faa`)：初始 Axnix 双语 Web 端 + Go 1.27 静态探针架构。
  - `v2.0.1` / `v2.0.2` (`fe08b44`, `8549a04`)：Pi 独立审查 12 项安全/工程修复 + 首轮 OVH-PVE 5 发行版实测。
  - `v2.0.3` (`1d67387`)：新增 7 发行版（共 12 Linux + macOS 14）深度对抗验证，修复分离式 PG `auto.conf`、openSUSE Usr-Merge SSH、Nginx 脑裂检测。
  - `v2.1.0` (`02b378f`, Phase 1.1)：内置 Chrome Root Store v45 + `VerifiedChains` Chrome 2027 独立检测页、Go 1.27 纯 PQ `MLKEM1024` 探测、5 维观测条、CycloneDX 1.7 默认输出、外部 CBOM 导入。
  - `v2.2.0` (`43036ec`, Phase 1.2)：单仓 `data/` 52 项知识库 + TLSRef 4 策略 × 10 发行版配置引擎 + `/api/v1/policies` + 双 CBOM 1.7/1.6 CI 校验。
  - `v2.3.0` (`5495f88`, Phase 2)：8 项 Codex 审查修复 + `quic-go` 真实 UDP HTTP/3 QUIC PQC 探测 + `/browser/` + `/project/`。
  - `v2.4.0` (`36d72c4`, Phase 3)：11 项 Codex 审查修复 + `/gm/` 国密专题与 TLCP 双模式适配器 + 只读 MCP Server & Skill + 标准跟踪中心与 Atom/RSS/JSON Feed。
  - `v2.5.0` (`3cb4d9b`, Phase 4)：10 项 Codex 审查修复 + 纯 Go 容器镜像扫描 `image-scan` + 离线多主机聚合 `fleet-summary` 与 `/fleet/` 工作台 + MCP 扩展至 8 工具。

---

## 2. 已实现功能全量清单

> 状态说明：`Production Ready`（已实现且经充分测试/对抗验证）、`Implemented`（已实现但真实场景或边界验证仍有限）、`Partial`（部分实现）、`Prototype`（原型/演示）、`Planned`（仅规划）、`Not Implemented`（未实现）。

| # | 功能名称与用途 | 前端路径 | 后端 API / CLI 命令 | 核心代码文件 | 实现原理与支持范围 | 当前限制与边界 | 测试验证情况 | 完成状态 |
|---|---|---|---|---|---|---|---|---|
| 1 | **在线 TLS / PQC 实时检测**（TCP 混合/纯 PQ 握手、Wire ClientHello 字节数与 HRR 观测、CDN 边缘识别） | `/en/`, `/zh/`（`/` 302） | `POST /api/scan`；`updatetls scan --host` | `engine/pkg/probe/scanner.go`, `tlsrecord.go`, `ssrf.go`, `src/pages/api/scan.ts`, `src/pages/[lang]/index.astro` | 单次 DNS 解析钉死 IP，连续发 3 次独立 TLS 握手（默认混合 ML-KEM、经典回退、纯 `MLKEM1024`）+ 自定义 `tlsTapConn` 抓线缆 ClientHello 大小与 HRR 魔数 + 钉死 IP HTTP HEAD 判 CDN/HSTS/Alt-Svc | 仅支持 `443/8443/853/465/993/995` 公开域名；**首页首屏静态展示为 `cloudflare.com` Demo 数据**（带黄色 Demo 徽章），点击探测才发真实请求；不支持 STARTTLS 端口；单探针源区域（无多 Region）；无法穿透 CDN 测源站 | 单元测试 + 实网 `cloudflare.com` 实测通过；`probe` 包单测覆盖率仅 18.9% | **Implemented** |
| 2 | **UDP HTTP/3 QUIC PQC 探测** | 嵌入 `/en/`, `/zh/` Panel 3 | 随 `POST /api/scan` 与 `updatetls scan` 自动执行 | `engine/pkg/probe/quic.go` | 使用 `quic-go v0.66.0` 对已校验钉死 IP 发 UDP QUIC v1（ALPN `h3`）握手，读取真实 `ConnectionState().TLS.CurveID` 并独立对 QUIC `PeerCertificates` 执行系统根验签 | 仅在 HTTPS 端口（443/8443）执行；2.8s 固定超时；不测试 QUIC 0-RTT 或纯 `MLKEM1024` over QUIC；未对 QUIC 证书链执行 Chrome 2027 信任路径分析 | 实网 `cloudflare.com` 实测 `QUIC v1 (h3) X25519MLKEM768 certVerified=true`；无 QUIC mock 单测 | **Implemented** |
| 3 | **Chrome 2027 P-256 CA 政策独立检测页** | `/en/chrome-2027/`, `/zh/chrome-2027/`（`/chrome-2027` 301） | 复用 `POST /api/scan` 的 `chrome2027` 字段 | `engine/pkg/probe/chromeroots/*`, `engine/pkg/probe/scanner.go`, `src/pages/[lang]/chrome-2027.astro`, `scripts/update-chrome-roots.sh` | 内嵌 Chromium `root_store.textproto` v45 的 95 个 `trust_anchors` + 44 个受限锚点 `constraints.json`，用 `x509.Verify` 构建 `VerifiedChains` 排查任意路径中 CA 的 ECDSA P-256 密钥，区分 6 种状态（含 `constrained_verified`） | **未实现真正的 CT/SCT 日志时间戳解析**（对 44 个带 `sct_not_after_sec` 约束的根仅标注 `constrained_verified` 提示人工核验）；Chrome Root Store 为静态快照需手动跑脚本更新 | 完整 5 组 X.509 合成链单测 + `TestChromeRootsEmbeddedConstraintsAndCount` + 实网验证 | **Implemented** |
| 4 | **PQC 兼容性知识库（Matrix）** | `/en/matrix/`, `/zh/matrix/`, `/[lang]/matrix/[slug]/`（52 详情页） | `GET /api/v1/matrix`；MCP `get_pqc_matrix` / `check_component` | `data/pqc-matrix.json`, `src/data/pqcMatrixBilingual.ts`, `src/pages/[lang]/matrix/*.astro`, `src/pages/api/v1/matrix.ts` | 单仓 JSON 驱动 52 项产品/发行版，含分类筛选、状态徽章、踩坑提示、升级命令与证据来源 URL | 52 项中仅 22 项有 OVH-PVE 真机实测（`live_tested_ovh_pve`），其余 30 项为 `upstream_documented`；无自动版本追踪/Repology 同步；无 `cve`/补丁粒度版本范围比较 | `scripts/validate-data.mjs` CI 校验 schema 与引用完整性 | **Implemented** |
| 5 | **TLSRef 风格配置配方生成器** | `/en/generator/`, `/zh/generator/`（`/generator` 301） | `GET /api/v1/policies`；MCP `get_upgrade_recipe` | `data/tls-policies.json`, `src/data/configRecipes.ts`, `src/pages/[lang]/generator.astro`, `src/pages/api/v1/policies.ts` | 动态规则驱动：**10 OS × 7 服务 × 3 拓扑 × 4 安全策略 = 840 组合**；在不支持原生 ML-KEM 的 OS 或 Caddy/OLS 上对 `pqc-required` 实行 fail-closed 阻断，不输出经典回退配置 | 仅支持 7 款服务端（缺 Envoy、Traefik、MySQL、Redis 等）；**无 CI 自动容器起服务验证这 840 套配置语法与握手**，仅部分核心组合在 OVH-PVE 手工/脚本实测 | `validate-data.mjs` + TypeScript 类型检查 + 部分组合 OVH-PVE 实测 | **Implemented** |
| 6 | **Go 离线主机审计探针 CLI** | `/en/audit/`, `/zh/audit/`（提供下载/命令指引） | `updatetls probe` | `engine/pkg/probe/host_audit.go`, `engine/pkg/host/*`, `engine/pkg/wire/*`, `engine/pkg/report/writer.go` | 纯 Go 静态二进制：读取 `/etc/os-release`、`/etc/crypto-policies`、`/proc` 监听与 maps、ELF `DT_NEEDED`/`.rodata`/Go `debug/buildinfo`、可信路径只读调用 `openssl`/`ssh`、`os.OpenRoot` 安全解析 Nginx/OpenSSH/PG 配置 + 可选本地回环 TLS/SSH/PG 实时握手；输出 0600 权限 4 文件 | 静态配置仅解析 Nginx/OpenSSH/PostgreSQL（不含 Apache/HAProxy/Caddy/MySQL/Redis 配置文件）；不调用 `dpkg`/`rpm`/`apk` 查软件包库；macOS/Windows 不支持 `/proc` 发现（仅 `proc_other.go` 占位）；默认跳过 `docker.sock` | **12 个 Linux 发行版 + macOS 14 真机验证** + CI 5 发行版 `--network=none` 冒烟 + 32 Go 单测 | **Production Ready**（Linux 主路径） / **Partial**（macOS/非主流服务） |
| 7 | **浏览器本地审计报告工作台 + Before/After Diff + CBOM 导/入** | `/en/audit/`, `/zh/audit/`（`/audit` 301） | CLI：`updatetls diff`；MCP：`compare_reports` | `src/pages/[lang]/audit.astro`, `engine/pkg/report/diff.go`, `cbom.go` | 浏览器本地解析 `report.json` 与第三方 CycloneDX 1.6/1.7 CBOM（Trivy/CBOMkit/cdxgen），支持 `IndexedDB` 历史存储、Before/After 差异对比、Markdown 导出与 `window.print()` 打印 PDF；CLI `diff` 含 4 档退出码 | 页面通过公共布局加载 Google Fonts（非严格零外链）；中文副标题残留 `CycloneDX 1.6` 旧文案；浏览器导出不含 SARIF/SPDX；外部 CBOM 导入单类上限 500 条 | CLI `diff` 经单测与 CI 校验；CBOM 1.7 与 1.6 均在 CI 经官方 JSON Schema 校验；前端工作台无 Playwright 自动化测试 | **Implemented** |
| 8 | **浏览器 PQC 检测** | `/en/browser/`, `/zh/browser/`（`/browser` 301） | `GET /api/v1/browser-tls` | `src/pages/api/v1/browser-tls.ts`, `src/pages/[lang]/browser.astro` | 仅当 `TRUST_TLS_EDGE_HEADERS=true` 时读取单一配置头源（`X-UpdateTLS-*` 或 `X-CF-*`），缺曲线返回 `verified_tls_curve_missing`，无代理返回 `unverified_proxy_missing`，拒绝按 UA 造假 | 独立直连 Node/Astro 开发环境无法获得真实 TLS 曲线，强依赖前置 Nginx (OpenSSL 3.5+) 或 Cloudflare Worker 透传；未在真实 Nginx `$ssl_curve` 反向代理下端到端联调 | curl 伪造头防绕过实测通过；缺真实反代联调测试 | **Implemented** |
| 9 | **纯前端项目依赖密码学审计** | `/en/project/`, `/zh/project/`（`/project` 301） | 无后端 API（100% 浏览器本地） | `src/lib/projectDepAudit.ts`, `src/pages/[lang]/project.astro` | 解析 `go.mod`、`Cargo.lock`、`package-lock.json`(v1/v2/v3)/`package.json`、`requirements.txt`、`composer.lock`、`pom.xml`，支持 semver `engines.node` 范围校验与 CycloneDX 1.7 CBOM 导出 | **仅基于轻量正则/JSON 规则匹配已知约 25 个密码学包**，非完整 AST/CodeQL/传递依赖图分析；`composer.lock` 仅关键词检测未解析精确版本；不支持 `go.sum`、`poetry.lock`、`yarn.lock`、`pnpm-lock.yaml`、`build.gradle`、`*.csproj` | Node 24 回归脚本覆盖 6 种格式与边界用例；无前端 E2E | **Implemented**（轻量依赖清单级） |
| 10 | **国密与信创专题 + TLCP 1.1 双模式探测** | `/en/gm/`, `/zh/gm/`（`/gm` 301） | `updatetls tlcp-probe --target` | `engine/pkg/tlcp/*`, `scripts/build-tongsuo.sh`, `src/pages/[lang]/gm.astro` | 默认静态版发送纯 Go GB/T 38636 TLCP 1.1 (`0x0101`) ClientHello 并解析 ServerHello 套件与双证书数；提供 `//go:build cgo && tongsuo` 可选 CGO/Tongsuo `NTLS_client_method()` 适配器 | **CGO/Tongsuo 适配器尚未在真实 Tongsuo 8.4 环境完成编译与实网国密站点握手验证**；不支持 RFC 8998 TLS 1.3 商密握手、DTLCP、SM9、ZUC、SM2+ML-KEM 混合或密码卡硬件；无 Web 在线 TLCP 探测入口 | 纯 Go 线缆探测有 3 个 mock TCP 单测（含畸形包拒绝，76.0% 覆盖）；CGO 分支仅代码审查未实编实测 | **Partial** |
| 11 | **纯 Go 容器镜像离线扫描** | 在 `/en/fleet/` 展示 CLI 用法 | `updatetls image-scan --tar`；MCP `scan_image_tar` | `engine/pkg/container/image_scan.go`, `container_test.go` | 零 Docker 依赖读取 `docker save` / OCI layout / rootfs tar，处理 `.wh.*` whiteout，扫描 `/etc/os-release`、`libcrypto.so*` OpenSSL ELF 横幅、Go `debug/buildinfo` 及 Nginx/SSH 配置，输出标准 `report.json` + CBOM 1.7 | 仅扫描 `usr/local/bin/`、`app/`、`usr/bin/` 下无后缀 Go 二进制；**不解析 dpkg/rpm/apk 数据库**、**不扫描 Java/Python/Node/Rust 依赖**、**不支持远程 Registry 拉取或实时运行中容器（Docker/containerd API）** | 2 个合成多层级 tar+whiteout+symlink 单测（66.3% 覆盖）；未在大体积真实 `docker save` 镜像做性能/内存压测 | **Implemented** |
| 12 | **离线多主机 Fleet 聚合工作台 & CLI** | `/en/fleet/`, `/zh/fleet/`（`/fleet` 301） | `updatetls fleet-summary --dir`；MCP `summarize_fleet` | `engine/pkg/report/fleet.go`, `fleet_test.go`, `src/pages/[lang]/fleet.astro` | 批量汇总多个主机与容器 `report.json`（浏览器上限 200 份，CLI 上限 500 份），输出 KPI、OS 分布、阻塞项排序与公式注入安全 CSV / Markdown / JSON；**页面内置“加载 4 资产演示舰队”按钮（明确为 Demo 数据）** | 仅汇总 UpdateTLS `report.json`，暂不支持在 `/fleet/` 直接汇总第三方 Trivy/CBOMkit CBOM；无持续监控、告警、历史趋势曲线与多租户 RBAC | CLI 单测 + CLI/MCP E2E 实测通过；Web 端无 Playwright E2E | **Implemented** |
| 13 | **只读 Go MCP Server & Agent Skill** | 接入文档位于 `/[lang]/roadmap/` | `updatetls mcp`（stdio） | `engine/pkg/mcp/server.go`, `tools.go`, `mcp_test.go`, `skills/updatetls/SKILL.md` | 标准 stdio JSON-RPC 2.0（protocol `2025-03-26`），暴露 8 个只读工具（知识库/组件/策略/本机审计/报告 Diff/标准/镜像 tar/Fleet 目录），零网络监听、零写盘、防软链 | 尚未集成到真实 Claude Desktop / Cursor / Codex 客户端做交互实测；`audit_local_host` 固定无 `--target` 仅做被动发现，不支持通过 MCP 指定回环 target | 3 组 stdio JSON-RPC 单测（含非法协议与错误参数类型拦截）+ 真实管道 E2E | **Implemented** |
| 14 | **标准跟踪中心与多格式 Feed** | `/en/roadmap/`, `/zh/roadmap/`（`/roadmap` 301） | `GET /feeds/standards.{xml,rss,json}`；MCP `get_migration_policy` | `data/standards.json`, `src/pages/[lang]/roadmap.astro`, `src/pages/feeds/*.ts` | 8 项结构化标准记录（NIST / Chrome / Let's Encrypt / UK NCSC / GB/T 38636-2020 / China NGCC），前端按区域筛选，提供 Atom 1.0、RSS 2.0、JSON Feed 1.1 | 仅 8 条核心标准，人工维护，无上游自动抓取/变更提醒；未覆盖 EU CRA、CNSA 2.0、BSI TR-02102、ANSSI | XML/JSON 语法与条目数 E2E 实测通过 | **Implemented** |
| 15 | **国际化（EN/ZH）、SEO 与 GEO** | 全站 10 组 `/en/*` + `/zh/*` + 52×2 详情页 = 124 路由 | `/sitemap-index.xml`, `/sitemap-en.xml`, `/sitemap-zh.xml`, `/llms.txt` | `src/i18n/config.ts`, `AxnixLayout.astro`, `src/pages/sitemap-*.ts`, `src/pages/llms.txt.ts` | 完整双语切换、`canonical` + `hreflang`（`en`/`zh-Hans`/`x-default`）、分语言 Sitemap、`llms.txt`、部分页面 JSON-LD | **缺失 `robots.txt`**；仅 3 个页面模板输出 JSON-LD；无 OG Image / Twitter Card meta 标签；`lastmod` 在 sitemap 静态路径处硬编码为 `2026-12-09` | 路由 200/301 与 XML 校验通过；未上线抓 Google Search Console / CWV | **Partial** |

---

## 3. TLS / PQC 检测引擎详细分析

### 3.1 底层实现与密码库

- **TCP TLS 引擎**：Go `1.27.0` 标准库 `crypto/tls` + `crypto/x509`（纯 Go，零 OpenSSL/CGO 依赖）。
- **UDP HTTP/3 QUIC 引擎**：`github.com/quic-go/quic-go v0.66.0`（复用 Go 1.27 `crypto/tls` 栈，暴露 `conn.ConnectionState().TLS.CurveID`）。
- **线缆旁路观测器**：自研 `tlsTapConn`（`engine/pkg/probe/tlsrecord.go`），包装 `net.Conn` 解析 TLS Record Header（支持跨多条 TLS Record 重组 `ClientHello` 与 `ServerHello`），实测 PQC vs 经典 `ClientHello` 字节数及 RFC 8446 HelloRetryRequest（HRR）魔数随机值（`CF 21 AD 74 E5 9A 61 11 BE 1D 8C 02 1E 65 B8 91 C2 A2 11 16 7A BB 8C 5E 07 9E 09 E2 C8 A8 33 9C`）。
- **本地协议线缆解析器**（`engine/pkg/wire/`）：纯 Go 实现 SSH `SSH_MSG_KEXINIT` 解析与 PostgreSQL `SSLRequest`（`0x04d2162f`）+ PG 17+ `Direct ALPN ("postgresql")` 握手。
- **TLCP 线缆与可选 CGO**：默认纯 Go 发送 GB/T 38636 `0x0101` ClientHello；可选 `-tags tongsuo` 编译链接 Tongsuo `NTLS_client_method()`。

### 3.2 协议与算法支持全景表

| 类别 | 项目 | 在线扫描 (`scan`) | 离线探针 (`probe` / `tlcp-probe`) | 说明与依据 |
|---|---|---|---|---|
| **TLS 版本** | TLS 1.3 | **支持** | **支持** | 在线优先 TLS 1.3，失败降级测 TLS 1.2；离线本地 TLS 允许 TLS 1.2–1.3 |
| | TLS 1.2 | **支持** | **支持** | 仅检测是否降级，不枚举全部弱密码套件 |
| | TLS 1.0 / 1.1 / SSLv3 | **不支持** | **不支持** | Go `MinVersion` 下限为 TLS 1.2，不做老旧协议漏洞扫描（非 testssl.sh 替代品） |
| **混合 PQC 密钥交换** | `X25519MLKEM768` (`0x11ec`) | **支持**（首选） | **支持** | Go 1.27 `tls.X25519MLKEM768` |
| | `SecP256r1MLKEM768` (`0x11eb`) | **支持** | **支持** | Go 1.27 `tls.SecP256r1MLKEM768` |
| | `SecP384r1MLKEM1024` (`0x11ed`) | **支持** | **支持** | Go 1.27 `tls.SecP384r1MLKEM1024` |
| **纯 PQC 密钥交换** | `MLKEM1024` (`0x0202`) | **支持**（独立 Probe 3） | **未启用** | 仅在在线 `scanner.go` 独立 Probe 3 测试；离线 `local_tls.go` 未单独探测纯 `MLKEM1024` |
| | `MLKEM768` / `MLKEM512` | **不支持** | **不支持** | Go 1.27 `crypto/tls` 未定义非 1024 的纯 ML-KEM CurveID |
| **传统密钥交换** | `X25519` / `P-256` / `P-384` / `P-521` | **支持**（独立 Probe 2 回退测试） | **支持** | 独立验证经典客户端兼容性 |
| **数字签名 / 证书** | RSA / ECDSA (P-256/384/521) / Ed25519 | **支持** | **支持** | DER 解析公钥算法、曲线位宽、签名算法与有效期 |
| | ML-DSA X.509 (`ML-DSA-44/65/87`) | **部分支持** | **部分支持** | 代码通过 `SignatureAlgorithm.String()` 识别 `ML-DSA` 字符串并标记 `mldsa_x509`，但未对真实 ML-DSA 证书做端到端握手验证 |
| | Merkle Tree Certificates (MTC) | **不支持** | **不支持** | 标准与 Go 运行时尚未落地，仅在知识库/Roadmap 跟踪 |
| **对称加密套件** | Go 1.27 TLS 1.3/1.2 默认套件 | **支持**（记录实际协商套件） | **支持** | 如 `TLS_AES_128_GCM_SHA256`、`TLS_AES_256_GCM_SHA384`、`TLS_CHACHA20_POLY1305_SHA256`；不做全套件穷举 |
| **应用 / 传输协议** | HTTPS (TCP 443/8443) | **支持** | **支持** | 支持 SNI、ALPN (`h2`, `http/1.1`)、IPv4/IPv6 |
| | HTTP/3 QUIC (UDP 443/8443) | **支持** | **不支持** | 仅在线 `scan` 通过 `quic-go` 探测；离线 `--target` 暂不支持 `quic://` |
| | Direct TLS 端口 (DoT 853, SMTPS 465, IMAPS 993, POP3S 995) | **支持**（跳过 HTTP HEAD） | **支持**（`tls://`） | 直接建立 TLS 握手 |
| | SSH (`SSH_MSG_KEXINIT`) | **不支持**（公网禁 22） | **支持**（`ssh://`） | 解析服务端 KEX 列表（`mlkem768x25519-sha256` / `sntrup761` / 经典）及服务端首选顺序，剔除 `ext-info-s`/`kex-strict-s` 伪算法 |
| | PostgreSQL TLS | **不支持** | **支持**（`postgres://`） | 同时支持传统 `SSLRequest` 与 PG 17+ `Direct ALPN ("postgresql")` 双模式 |
| | MySQL / MariaDB / SMTP / IMAP / LDAP STARTTLS | **不支持** | **不支持** | 尚未实现对应协议升级帧 |
| | GB/T 38636 TLCP 1.1 | **不支持** | **部分支持**（`tlcp-probe`） | 纯 Go 线缆探测 ServerHello + 双证书计数；可选 CGO/Tongsuo 完整握手（未实测） |
| | RFC 8998 (TLS 1.3 商密套件) / IPsec / WireGuard | **不支持** | **不支持** | 未实现探测 |

### 3.3 探测机制与关键边界

1. **默认协商 vs 指定能力验证 vs 经典回退**：
   - 在线 `ScanPublicHost()` 对同一钉死 IP 串行执行 **3 次 TCP 握手 + 1 次 UDP QUIC 握手 + 1 次 HTTP HEAD**：
     - **Probe 1（默认协商）**：提供 `[X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, P256, P384]`，观测真实默认协商组与 ClientHello 线缆大小/HRR。
     - **Probe 2（经典回退）**：仅提供 `[X25519, P256, P384]`，测经典 ClientHello 大小与兼容回退能力（二者差值即 PQC 握手开销）。
     - **Probe 3（纯 PQ）**：仅提供 `[MLKEM1024]`（TLS 1.3 only），通过 `isTLSGroupRejectionError()` 严格区分显式 TLS 协商告警（`40/47/70/71/109` → `not_supported`）与网络超时/裸 EOF（→ `probe_failed`）。
2. **X.509 信任链与 Chrome 2027 判定**：
   - 握手本身使用 `InsecureSkipVerify: true` 以确保即使自签/过期证书也能采集完整 DER 链与真实协商曲线；随后独立执行两套 `x509.Verify`：
     - 系统根证书库验签（用于报告常规 TLS 信任状态）；
     - 内置 **Chrome Root Store v45（95 个 `trust_anchors`）** 验签构建全部 `VerifiedChains`，检查每条路径中非叶子 CA 证书（含服务端未下发但验证补齐的 Root CA）是否存在 ECDSA P-256 公钥，并检查命中根是否在 44 个受限根列表（`constraints.json`）中，输出 6 态结论（`affected_all_paths` / `affected_partial_paths` / `constrained_verified` / `not_affected_verified` / `observed_p256_ca` / `unknown`）。
3. **CDN 边缘 vs 源站边界**：
   - 仅基于钉死 IP 的 HTTP HEAD 响应头（`cf-ray`/`server: cloudflare`/`x-amz-cf-id`/`x-served-by` 等）启发式识别 CDN，并在 UI 明确声明“公网无法观测 CDN→源站段是否启用 ML-KEM”。
4. **IPv4 / IPv6**：
   - `ResolveAndPin()` 优先选取第一个公网 IPv4（无 IPv4 时选公网 IPv6），单次扫描仅测 1 个 IP，**不会同时遍历全部 A/AAAA 记录**。
5. **已知误报 / 漏报风险**：
   - **多边缘节点/DNS 轮询漏报**：仅测首个解析 IP，若域名存在混合部署的多台后端/多 CDN PoP，无法发现其余节点差异。
   - **Chrome CT/SCT 约束未真正校验**：命中 44 个带 `sct_not_after_sec` 根锚点时，只能诚实降级为 `constrained_verified`（不确定），无法自动验证 SCT 时间戳。
   - **纯 `MLKEM1024` 探测遇怪异中间件**：若防火墙/负载均衡对不支持的曲线直接发 TCP RST 而非标准 TLS Alert，会被保守归为 `probe_failed` 而非 `not_supported`。
   - **隐藏 CDN**：若反代抹除了厂商响应头，会被诚实标为 `No CDN Header (Unconfirmed)` 而不会盲猜为直连源站。
   - **离线探针中证据分层**：严格区分 `observed_live`（真实线缆握手）、`configured`（配置文件静态解析）、`capable`（二进制/库版本具备能力）、`classical_only`（确认仅经典）与 `unknown`（证据不足）。

---

## 4. PQC 兼容性知识库（`data/pqc-matrix.json`）

### 4.1 规模统计与分布

- **总条目数**：**52 项**（`dataVersion: "2026-12-09.2"`, `updatedAt: "2026-12-09"`）
- **按分类分布**：
  - `distro`（操作系统）：**19 项**
  - `library`（密码库）：**11 项**
  - `runtime-db`（数据库与编程语言运行时）：**8 项**
  - `webserver`（Web 服务端）：**6 项**
  - `ssh-proxy`（SSH / 代理 / 网络组件）：**4 项**
  - `edge-client`（CDN / 云与浏览器）：**4 项**
- **按验证等级分布**：
  - `live_tested_ovh_pve`（OVH-PVE 真机实测）：**22 项**
  - `upstream_documented`（官方文档/Release Notes 核验）：**30 项**
- **按 PQC 状态分布**：`default`（23）、`capable`（19）、`unsupported`（7）、`partial`（3）。

### 4.2 全量 52 项收录清单

| # | Slug | 名称 | 分类 | 状态 | 最低 PQC 版本 | 默认启用版本 | 验证等级 | 核验日期 |
|---:|---|---|---|---|---|---|---|---|
| 1 | `debian-13` | Debian 13 (Trixie) | distro | default | 13.0 | 13.0 (OpenSSL 3.5 + OpenSSH 10.0) | live_tested_ovh_pve | 2026-12-09 |
| 2 | `debian-12` | Debian 12 (Bookworm) | distro | unsupported | N/A (Stock OpenSSL 3.0.15) | Not in stock repo | live_tested_ovh_pve | 2026-12-09 |
| 3 | `debian-11` | Debian 11 (Bullseye LTS) | distro | unsupported | N/A (OpenSSL 1.1.1w) | Not supported | upstream_documented | 2026-12-09 |
| 4 | `rocky-linux-8` | Rocky Linux 8 / RHEL 8 | distro | unsupported | N/A (OpenSSL 1.1.1k) | Not supported | upstream_documented | 2026-12-09 |
| 5 | `ubuntu-20-04` | Ubuntu 20.04 LTS (Focal) | distro | unsupported | N/A (OpenSSL 1.1.1f) | Not supported | upstream_documented | 2026-12-09 |
| 6 | `ubuntu-24-04` | Ubuntu 24.04 LTS (Noble) | distro | unsupported | N/A (Stock OpenSSL 3.0.13) | Not in stock repo | live_tested_ovh_pve | 2026-12-09 |
| 7 | `ubuntu-26-04` | Ubuntu 26.04 LTS | distro | default | 26.04 | 26.04 (OpenSSL 3.5 + OpenSSH 10.2) | live_tested_ovh_pve | 2026-12-09 |
| 8 | `rhel-10` | RHEL 10 / AlmaLinux 10 / Rocky 10 | distro | default | 10.0 | 10.0 (crypto-policies) | upstream_documented | 2026-12-06 |
| 9 | `openssl-3-5` | OpenSSL 3.5 LTS | library | default | 3.5.0 | 3.5.0 | live_tested_ovh_pve | 2026-12-01 |
| 10 | `go-1-27` | Go 1.27 (crypto/tls + crypto/mldsa) | runtime-db | default | 1.24 (ML-KEM) · 1.27 (ML-DSA) | 1.27.0 (Pure Go, CGO_ENABLED=0) | live_tested_ovh_pve | 2026-12-09 |
| 11 | `aws-lc` | AWS-LC | library | default | 1.38.0 | 1.46.0+ | upstream_documented | 2026-12-01 |
| 12 | `rustls` | Rustls | library | default | 0.23.22 | 0.23.27 (with aws-lc-rs) | upstream_documented | 2026-12-03 |
| 13 | `nginx` | Nginx | webserver | capable | Linked OpenSSL >= 3.5.0 | Depends on OS OpenSSL & config | live_tested_ovh_pve | 2026-12-05 |
| 14 | `caddy` | Caddy | webserver | default | 2.9.1 (Go 1.24 build) | 2.10+ (Go 1.24–1.27) | live_tested_ovh_pve | 2026-12-01 |
| 15 | `openlitespeed` | OpenLiteSpeed | webserver | partial | 1.8.3+ (Bundled BoringSSL) | 1.8.4+ | upstream_documented | 2026-12-04 |
| 16 | `openssh` | OpenSSH | ssh-proxy | default | 9.9 | 10.0 (mlkem768x25519-sha256 default) | live_tested_ovh_pve | 2026-12-01 |
| 17 | `postgresql` | PostgreSQL (TLS) | runtime-db | capable | 18.0 (ssl_groups + OpenSSL 3.5) | Not enabled by default in 18.7 | live_tested_ovh_pve | 2026-12-03 |
| 18 | `haproxy` | HAProxy | ssh-proxy | capable | 3.0+ (OpenSSL 3.5 or AWS-LC) | 3.2 LTS (depends on TLS backend) | live_tested_ovh_pve | 2026-12-01 |
| 19 | `ubuntu-22-04` | Ubuntu 22.04 LTS (Jammy) | distro | unsupported | N/A (Stock OpenSSL 3.0.2) | Not in stock repo | upstream_documented | 2026-12-09 |
| 20 | `rocky-linux-9` | Rocky Linux 9 (EL9) | distro | capable | 9.x (OpenSSL 3.5.9 + OpenSSH 9.9p1 backport) | Policy-restricted under DEFAULT | live_tested_ovh_pve | 2026-12-09 |
| 21 | `rocky-linux-10` | Rocky Linux 10 (EL10) | distro | default | 10.0 | 10.0 (OpenSSL 3.5 + OpenSSH 9.9+ DEFAULT) | live_tested_ovh_pve | 2026-12-09 |
| 22 | `almalinux-9` | AlmaLinux 9 (EL9) | distro | capable | 9.x (OpenSSL 3.5 backport stream) | Policy-gated by crypto-policies | upstream_documented | 2026-12-09 |
| 23 | `almalinux-10` | AlmaLinux 10 (EL10) | distro | default | 10.0 | 10.0 (OpenSSL 3.5 + OpenSSH 9.9+) | upstream_documented | 2026-12-09 |
| 24 | `fedora-44` | Fedora Linux 44 | distro | default | Fedora 42+ (OpenSSL 3.5) | Fedora 44 (OpenSSL 3.5.9 + OpenSSH 10.2p1) | live_tested_ovh_pve | 2026-12-09 |
| 25 | `opensuse-leap-16` | openSUSE Leap 16.0 | distro | capable | 16.0 (OpenSSL 3.5.0) | Policy-restricted under DEFAULT | live_tested_ovh_pve | 2026-12-09 |
| 26 | `alpine-3-24` | Alpine Linux 3.24 (musl) | distro | default | 3.22+ (OpenSSL 3.5) | 3.24 (OpenSSL 3.5+ on musl) | live_tested_ovh_pve | 2026-12-09 |
| 27 | `arch-linux` | Arch Linux (Rolling) | distro | default | Rolling (2025-04+) | Rolling (OpenSSL 4.1.1 + OpenSSH 10.6p2 + PG 18.7) | live_tested_ovh_pve | 2026-12-09 |
| 28 | `openeuler-25-03` | openEuler 25.03 | distro | partial | Stock OpenSSL 3.0.12 (OpenSSH 9.6p1 sntrup761) | Not enabled in stock OpenSSL 3.0.12 | live_tested_ovh_pve | 2026-12-09 |
| 29 | `devuan-5` | Devuan 5 (Daedalus · SysVinit) | distro | unsupported | N/A (OpenSSL 3.0.22 + OpenSSH 9.2p1) | Not in stock repo | live_tested_ovh_pve | 2026-12-09 |
| 30 | `openssl-4-1` | OpenSSL 4.1 (libcrypto.so.4) | library | default | 4.0.0 | 4.1.1 (Default Provider) | live_tested_ovh_pve | 2026-12-09 |
| 31 | `boringssl` | BoringSSL (Google) | library | default | 2024-Q3+ (X25519MLKEM768) | HEAD (Chrome, Envoy, OLS) | upstream_documented | 2026-12-09 |
| 32 | `gnutls` | GnuTLS | library | capable | 3.8.9+ (ML-KEM hybrid groups) | 3.8.10+ (policy-dependent) | upstream_documented | 2026-12-09 |
| 33 | `nss` | Mozilla NSS | library | default | 3.105+ (X25519MLKEM768) | 3.107+ (Firefox & Linux NSS) | upstream_documented | 2026-12-09 |
| 34 | `wolfssl` | wolfSSL | library | capable | 5.7.2+ (Native ML-KEM / ML-DSA) | Opt-in compile flags (`--enable-mlkem`) | upstream_documented | 2026-12-09 |
| 35 | `tongsuo` | Tongsuo (铜锁 · GM/T + PQC) | library | capable | 8.4+ (TLCP + Hybrid PQC) | Opt-in build & TLCP/TLS1.3 config | upstream_documented | 2026-12-09 |
| 36 | `openhitls` | openHiTLS (国产开源密码库) | library | capable | 0.2+ (ML-KEM / ML-DSA / SLH-DSA + GM/T) | Modular compile-time selection | upstream_documented | 2026-12-09 |
| 37 | `gmssl` | GmSSL (国密密码库) | library | partial | 3.1+ (SM2/SM3/SM4/TLCP + LMS/XMSS) | GM/T default; stateful hash-based PQ | upstream_documented | 2026-12-09 |
| 38 | `apache-httpd` | Apache HTTP Server (mod_ssl) | webserver | capable | 2.4.x linked to OpenSSL 3.5+ | Depends on host OpenSSL & SSLOpenSSLConfCmd | live_tested_ovh_pve | 2026-12-09 |
| 39 | `traefik` | Traefik Proxy | webserver | default | v3.3+ (Go 1.24 build) | v3.4+ (Go 1.24–1.27 default) | upstream_documented | 2026-12-09 |
| 40 | `envoy` | Envoy Proxy | webserver | capable | 1.33+ (BoringSSL X25519MLKEM768) | 1.34+ (`ecdh_curves` config) | upstream_documented | 2026-12-09 |
| 41 | `curl` | curl / libcurl | ssh-proxy | capable | Depends on TLS backend | Default when linked to OpenSSL 3.5+/AWS-LC | upstream_documented | 2026-12-09 |
| 42 | `strongswan` | strongSwan (IPsec IKEv2) | ssh-proxy | capable | 6.0.0 (RFC 9370 IKEv2 + ML-KEM) | Opt-in `proposals` | upstream_documented | 2026-12-09 |
| 43 | `mysql` | MySQL 8.4 / 9.x | runtime-db | capable | 8.4 / 9.x linked to OpenSSL 3.5+ | Depends on OS/bundled OpenSSL | upstream_documented | 2026-12-09 |
| 44 | `mariadb` | MariaDB 11.x | runtime-db | capable | 11.x linked to OpenSSL 3.5+ | Default on OpenSSL 3.5+ distros | upstream_documented | 2026-12-09 |
| 45 | `redis-valkey` | Redis / Valkey (TLS) | runtime-db | capable | Redis 7.2+ / Valkey 8.x (OpenSSL 3.5+) | Opt-in (`tls-port`) | upstream_documented | 2026-12-09 |
| 46 | `nodejs` | Node.js (v22 / v24 / v26) | runtime-db | default | Node.js 24+ (OpenSSL 3.5 bundled) | Node.js 24 LTS / 26 | upstream_documented | 2026-12-09 |
| 47 | `python` | Python (ssl / cryptography) | runtime-db | capable | Linked OpenSSL 3.5+ (or cryptography 45+) | Inherits linked OpenSSL 3.5+ | upstream_documented | 2026-12-09 |
| 48 | `java-jdk` | OpenJDK / Java (JSSE) | runtime-db | default | JDK 24 (JEP 496/497) / JDK 25+ TLS | JDK 25 LTS / 26 (SunJSSE) | upstream_documented | 2026-12-09 |
| 49 | `cloudflare-edge` | Cloudflare Edge & Origin Pull | edge-client | default | Enabled globally (2024+) | Default Edge + Full (Strict) Origin Pull | live_tested_ovh_pve | 2026-12-09 |
| 50 | `aws-cloudfront` | AWS CloudFront & ALB | edge-client | capable | 2025 PQ Security Policies | Opt-in ALB / Default CloudFront | upstream_documented | 2026-12-09 |
| 51 | `chrome-chromium` | Google Chrome / Edge (Chromium) | edge-client | default | Chrome 131+ (X25519MLKEM768) | Chrome 131+; 164+ Mar 2027 P-256 CA | upstream_documented | 2026-12-09 |
| 52 | `firefox` | Mozilla Firefox | edge-client | default | Firefox 132+ (X25519MLKEM768) | Firefox 132+ (NSS 3.105+) | upstream_documented | 2026-12-09 |

### 4.3 数据模型、消费与拆分评估

- **存储与校验**：单仓 `data/pqc-matrix.json` 为主源，同步一份内嵌至 `engine/pkg/mcp/data/pqc-matrix.json`；`scripts/validate-data.mjs` 在 CI 校验必填字段、合法枚举、`generatorPreset` 外键及两份文件字节完全一致。
- **当前短板**：`minPqcVersion` 与 `defaultEnabledVersion` 为**人类可读字符串**（而非机器可比对的 semver/OSV 区间数组），因此无法直接用于自动版本比对；缺少 `distroBackport` 结构化字段与自动上游追踪脚本；尚未收录 Safari、macOS、Windows、OpenWrt、银河麒麟、统信 UOS、MongoDB、PHP、.NET、Fastly、Akamai、阿里云/腾讯云。
- **消费方**：Web 端（SSR 详情页）、REST API（`GET /api/v1/matrix`）与 Go MCP Server（`get_pqc_matrix`/`check_component`）已共同消费；离线 Go CLI `probe` 尚未直接消费该 JSON（探针规则仍硬编码在 Go 中）。
- **独立开源拆分评估**：当前阶段**暂不建议立即拆仓**（单仓维护效率更高），但数据结构已基本与 Astro 解耦；若未来演进出机器可读版本区间模型（类 OSV / endoflife.date），可拆分为独立 `updatetls/pqc-data` 仓库接受社区 PR。

---

## 5. 配置生成器（`/generator/` & `src/data/configRecipes.ts`）

### 5.1 覆盖矩阵与组合数

- **支持服务（7 款）**：`nginx`、`caddy`、`apache-httpd`、`openssh`、`postgresql`、`haproxy`、`openlitespeed`。
- **支持操作系统（10 个，全部为 OVH-PVE 真机验证过的发行版 Profile）**：
  - 原生 PQC (`pqcNative: true`, 6 个)：`debian-13` (OpenSSL 3.5.10)、`ubuntu-2604` (3.5.5)、`fedora-44` (3.5.9)、`rhel-10` (3.5.x)、`opensuse-16` (3.5.0)、`arch-linux` (4.1.1)。
  - 非原生 / 策略受限 (`pqcNative: false`, 4 个)：`ubuntu-2404` (3.0.13)、`debian-12` (3.0.15)、`rhel-9` (3.5.9 policy-gated / 3.2.2)、`openeuler-2503` (3.0.12)。
- **支持拓扑（3 种）**：`direct`（直连源站）、`cloudflare`（Cloudflare CDN + Origin）、`aws-alb`（AWS ALB/CloudFront）。
- **支持安全策略（4 套，受 TLSRef 启发，定义于 `data/tls-policies.json`）**：
  - `pqc-preferred`（推荐：TLS 1.2/1.3 + `X25519MLKEM768:SecP256r1MLKEM768/X25519:secp384r1`）
  - `pqc-required`（严格内网：仅 TLS 1.3 + `X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024`）
  - `modern`（现代仅 TLS 1.3 + 混合优先）
  - `compatible`（兼容：含 `prime256v1` 回退）
- **总有效组合**：`10 × 7 × 3 × 4 = 840` 套（全部由 `buildConfigRecipe()` O(1) 动态拼装，不再手工维护 108 份静态表）。

### 5.2 防炸机与验证实况

- **防不兼容/炸机机制**：
  - 所有配方均含 4 块输出：`preflightCmd`（前置检查）、`configDiff`（带 `ctx/del/add` 的差异）、`verifyCmd`（含 `nginx -t` / `sshd -t` / `updatetls probe`）、`rollbackCmd`（回滚命令）。
  - OpenSSL 3.5+ 策略使用 `/` 元组优先级分隔符；在 `pqcNative: false` 的系统（或无法强制纯 ML-KEM 的 Caddy/OpenLiteSpeed）选择 `pqc-required` 时，**强制返回 `crash-risk-upgrade-needed` 与纯注释阻断配方**，避免生成服务无法启动或违背策略的配置。
- **真实测试状态（诚实区分）**：
  - **已真机验证的子集**：在 OVH-PVE `CT 251–262` 上实测验证过 Debian 13 Nginx/OpenSSH、Ubuntu 26.04 PG 18.7 (`ssl_groups`) / Nginx、Fedora 44 Caddy / `crypto-policies`、openSUSE 16 Nginx / Usr-Merge SSH、Arch Linux OpenSSL 4.1.1 / PG 18.7、Ubuntu 24.04 Apache2 / HAProxy、Rocky 9/10、Alpine 3.24、openEuler 25.03。
  - **仅依据官方文档生成（未在容器 CI 自动实测）**：OpenLiteSpeed 1.8.4+、HAProxy 3.x + OpenSSL 3.5 `ssl-default-bind-curves`、Apache HTTPD 2.4 + OpenSSL 3.5 `SSLOpenSSLConfCmd Curves`、全部 `pqc-required` 负向拒绝测试。
- **技术债与维护成本**：
  - 模板逻辑硬编码在 `src/data/configRecipes.ts`（485 行 TypeScript 嵌套 `if` 分支），未如 TLSRef 那样做声明式模板文件分离；
  - 缺乏 GitHub Actions + Docker/Testcontainers 自动把生成的配置写入真实 Nginx/Apache/HAProxy/PG 容器执行语法检查与握手验证的 CI 矩阵。

---

## 6. Go 离线探针深度分析（`engine/`）

### 6.1 CLI 子命令、架构与二进制规格

- **全部 8 个子命令**（`engine/cmd/updatetls/main.go`）：
  1. `updatetls probe [--out dir] [--overwrite] [--target URL]... [--sni host] [--allow-non-loopback] [--no-exec] [--redact-host] [--redact] [--postgres-dir dir] [--cbom-spec 1.7|1.6] [--timeout sec] [--json]`
  2. `updatetls diff [--json] <before/report.json> <after/report.json>`（退出码：`0` 一致、`1` 有变更、`2` 错误、`3` 不可比）
  3. `updatetls scan --host <domain[:port]> [--timeout sec]`
  4. `updatetls tlcp-probe --target <host:port> [--sni host] [--timeout sec]`
  5. `updatetls image-scan --tar <path> [--out dir] [--overwrite] [--cbom-spec 1.7|1.6] [--json]`
  6. `updatetls fleet-summary --dir <dir> [--format json|md|csv]`
  7. `updatetls mcp`（stdio JSON-RPC 2.0）
  8. `updatetls version`
- **发布平台（4 目标）**：`linux/amd64` (`GOAMD64=v1`)、`linux/arm64`、`darwin/amd64`、`darwin/arm64`；**尚无 Windows 构建**（`proc_other.go` 仅返回空监听与提示）。
- **构建与体积**：`CGO_ENABLED=0 go build -trimpath -ldflags="-s -w"`；本地 `arm64` 二进制 `8.7 MB`，四平台 `.tar.gz` 为 `3.5–4.0 MB`，Linux 产物由 `scripts/build-release.sh` 通过 `readelf -d`/`readelf -l` 强制验证 `0 NEEDED`、`0 PT_INTERP`。
- **权限与离线运行**：
  - **无需 root 权限即可运行**（非 root 仍可做 OS/OpenSSL/SSH/可读配置/本地回环握手探测）；但非 root 无法读取其他用户进程的 `/proc/<pid>/fd`、`maps`、`exe` 或 `0600` 权限的 `/etc/postgresql/*/postgresql.conf`（权限不足时记录 `Warnings` 并降级，不崩溃）。
  - **100% 完全离线运行**（CI 5 发行版均在 `docker run --network=none` 断网容器内验证通过）；仅在用户显式传 `--target` 时发起本地回环（或需 `--allow-non-loopback` 显式授权的非回环）连接。
- **零修改系统保证**：探针从不修改 `/etc/*` 或重启任何服务；仅在指定非空 `--out` 目录时，通过 Go 1.27 `os.OpenRoot` 写入 4 个 `0600` 本地报告文件（默认拒绝覆盖已有文件、拒绝符号链）。

### 6.2 完整已实现检测规则清单（按证据类型区分）

| 规则模块 | 检测对象 | 代码位置 | 实现方式 | 产出状态 (`EvidenceState`) | 局限与未覆盖项 |
|---|---|---|---|---|---|
| **系统信息** | OS / Kernel / Arch | `probe/host_audit.go` | 读取 `/etc/os-release`、`/proc/sys/kernel/osrelease` | 元数据 | 不读取 `dpkg`/`rpm`/`apk` 软件包数据库 |
| **系统密码策略** | RHEL/Fedora/openSUSE `crypto-policies` | `probe/host_audit.go:89` | 读取 `/etc/crypto-policies/state/current` | `configured` | 不解析底层子策略文件是否启用/禁用具体曲线 |
| **Linux 监听与进程发现** | `/proc/net/tcp{,6}`, `/proc/<pid>/fd`, `maps`, `exe` | `host/proc_linux.go` | 纯 Go 解析 socket inode 映射（上限 4096 PID），检测映射中的 `libssl`/`libcrypto`/`libgnutls`/`libnss`/`libwolfssl` 及 `(deleted)` 已删除运行库 | 未删除库仅用于归因；`(deleted)` 标记 `unknown` 提示需重启 | 仅限当前 Linux PID/Net Namespace；macOS/Windows 为 `proc_other.go` 空实现 |
| **静态/动态二进制识别** | 监听进程的 ELF 可执行文件 | `host/elfscan.go` | `debug/buildinfo` 读取 Go 编译版本（>=1.24 → `capable`，<1.24 → `classical_only`）；`debug/elf` 提取 `DT_NEEDED`；`.rodata` 双标记启发式识别 BoringSSL/AWS-LC/Rustls(`aws_lc_rs` vs `ring`) | Go 进程：`capable` / `classical_only`；**注意：`.rodata` 提示（BoringSSL/Rustls）目前仅在 `elfscan.go` 解析返回，尚未在 `host_audit.go` 中生成独立 Finding！** | **重要实查发现**：`host_audit.go` 当前仅把 `owner.GoVersion` 转成 Finding，未消费 `owner.CryptoHints`（BoringSSL/Rustls 启发式）与 `DT_NEEDED` 生成 Finding |
| **OpenSSL CLI 能力** | `/usr/bin/openssl` | `probe/host_audit.go:391` | 信任路径校验（root 下校验 uid=0 且非 0022 可写）+ 干净 Env 执行 `openssl version` & `openssl list -kem-algorithms` | 含 ML-KEM → `capable`；否则 `classical_only`（`--no-exec` 跳过） | 仅代表系统默认 OpenSSL，不代表静态链接/独立编译守护进程 |
| **OpenSSH Client 能力** | `/usr/bin/ssh` | `probe/host_audit.go:507` | 执行 `ssh -V` & `ssh -Q kex` | 含 `mlkem768x25519-sha256` → `capable`；仅 `sntrup761` → `capable`（标注过渡态）；否则 `classical_only` | 明确标注仅测客户端二进制，非 `sshd` 运行态 |
| **Nginx 静态配置** | `/etc/nginx/nginx.conf` 及 `include` | `host/cfgparse/nginx.go` | `os.OpenRoot` 防穿越/防环路递归解析 `ssl_protocols`、`ssl_ecdh_curve`，支持多 server 脑裂检测 | `configured` / `classical_only` | 不解析自定义非 `/etc/nginx` 路径（除非编译/测试注入） |
| **OpenSSH 静态配置** | `/etc/ssh/sshd_config` + Usr-Merge `/usr/etc/ssh` + drop-in | `host/cfgparse/sshd.go` | 双 `os.OpenRoot` 遵循 OpenSSH `first-match-wins`、剥离行内 `#` 注释、识别 `Match` 作用域隔离 | `configured` / `classical_only` | 不解析 `Match` 块内部条件覆盖（仅隔离避免污染全局） |
| **PostgreSQL 静态配置** | Debian/Ubuntu/RHEL/Arch/PGDG `postgresql.conf` + 分离 `data_directory/postgresql.auto.conf` | `host/cfgparse/postgres.go` | `last-wins` 语义解析 `ssl`、`ssl_min_protocol_version`、`ssl_groups`、`ssl_ecdh_curve` | `configured` / `classical_only` | 命令行 `-c` 启动参数与未重载配置需实时探针确认 |
| **本地实时 TLS 握手** | `--target https://...` / `tls://...` | `wire/local_tls.go` | Go 1.27 真实 TLS 握手，测混合 ML-KEM 协商 + `verify=strict` 可选验签 | `observed_live` / `classical_only` / `unknown` | 默认仅允许回环；上限 32 目标、4 并发、单目标 5s |
| **本地实时 SSH 握手** | `--target ssh://127.0.0.1:22` | `wire/ssh_kexinit.go` | 读取 Banner 与真实 `SSH_MSG_KEXINIT` 服务端广告 KEX 算法及首选顺序 | `observed_live` / `classical_only` / `unknown` | 仅做 KEXINIT 阶段广告观测（不认证、不消耗登录配额） |
| **本地实时 PostgreSQL TLS** | `--target postgres://...?mode=auto\|sslrequest\|direct` | `wire/postgres_tls.go` | 真实 `SSLRequest` 与 PG 17+ `Direct ALPN ("postgresql")` 双模式 TLS 握手 | `observed_live` / `classical_only` / `unknown` | 不测试 MySQL / MariaDB / Redis TLS |
| **容器运行时（`probe` 默认）** | `docker.sock` | `probe/host_audit.go:291` | 默认显式跳过 | `unknown` | 需改用 `updatetls image-scan --tar` 扫描导出镜像 |
| **容器镜像 tar 扫描（`image-scan`）** | Docker save / OCI / rootfs `.tar` | `container/image_scan.go` | 按层叠加与 `.wh.*` 处理，扫 `/etc/os-release`、`libcrypto.so*` OpenSSL 横幅、Go `buildinfo`、Nginx/SSH 配置 | `capable` / `configured` / `classical_only` / `unknown` | 不解析 dpkg/rpm/apk、非标准路径二进制或 BoringSSL/Rustls |

### 6.3 敏感信息脱敏机制（`engine/pkg/report/redact.go`）

- `--redact-host`：仅脱敏主机名。
- `--redact`（完整脱敏）：在写入 JSON/CBOM/MD/HTML 之前，将主机名、非回环 IPv4/IPv6、显式 SNI/非回环目标域名（按长度降序与边界匹配防前缀误替换）、证书 `subject=` 全部替换为确定性伪标识（`[REDACTED-HOST]`、`[REDACTED-IP-1]`、`[REDACTED-SNI-1]`、`[REDACTED-CERT]`），且保持 Before/After Diff 可比性。
- **未覆盖的潜在识别信息**（已在报告 `privacyBoundary` 中披露）：OS 版本、软件包版本、本地监听端口列表、以及本地可执行文件路径（例如本次真实运行在 `source` 中暴露了 `/home/<username>/...`，说明 `--redact` **目前不会脱敏本地用户名路径**）。

---

## 7. 审计报告与数据标准

### 7.1 `report.json` 数据结构与 Schema 设计

- **Schema 版本**：`updatetls.audit.v1`（另有在线扫描 `updatetls.scan.v1`、Fleet 汇总 `updatetls.fleet-summary.v1`、TLCP `updatetls.tlcp.v1`、Browser TLS `updatetls.browser-tls.v1`）。
- **版本化防误报**：报告内嵌 `rulesVersion`（当前 `updatetls.rules.2026-12-09.1`），`diff.go` 比对时会检测 `before.RulesVersion != after.RulesVersion` 并写入 `Warnings`，避免规则变更被误判为服务器变更。
- **状态模型评估（诚实评估）**：
  - 当前离线报告仍采用 **单一主状态枚举 `evidenceState`**（`observed_live` / `configured` / `capable` / `classical_only` / `unknown`）+ 辅助字段 `evidenceKind`（`negotiated` / `advertised` / `configured` / `binary_capability` / `unknown`）+ `confidence`（`high` / `medium` / `low`）。
  - **尚未实现** 独立的 `Capability × Activation × Evidence` 三维正交字段，也尚无 `unsupported` / `not_applicable` 独立枚举值（`classical_only` 同时承载了不支持与仅经典状态）。
  - **多算法维度**：在线扫描已通过 `ScanDimensions` 拆分 5 维（默认 KEX / 混合 PQC / 纯 PQ / 经典回退 / 认证与 CA 2027）；但离线主机报告仍以服务/组件为粒度，尚未系统区分代码签名、数据静态加密与内核密码模块。
- **评分规则**：**刻意不提供单一 0–100 加权总分或 A–F 字母评级**，而是直接呈现 5 档 `coverage` 计数（`observedLive` / `configured` / `capable` / `classicalOnly` / `unknown`）。

### 7.2 Before/After Diff 匹配逻辑（`engine/pkg/report/diff.go`）

- 按 `Finding.ID` 精确匹配升级前后两份报告，通过 `effectiveRank` 严格排序（`observed_live(5) > configured(4) > capable(3) > classical_only(1)`），并显式处理 `unknown` 转换（任何转为 `unknown` 均记为告警/不可确认，绝不误判为改善）。
- 当两份报告处于不同 `redactionMode` 或不同 `hostname` 时，输出 `comparable: false` 与退出码 `3`（`DiffExitIncomparable`）。

### 7.3 导出格式、CycloneDX 与第三方兼容

| 能力 | 状态 | 实查细节 |
|---|---|---|
| **CycloneDX 1.7（默认）** | **已实现并通过 CI 官方 Schema 校验** | `engine/pkg/report/cbom.go` 使用 OWASP 1.7 `algorithmFamiliesEnum` / `ellipticCurvesEnum` / `parameterSetIdentifier` / `classicalSecurityLevel` / `nistQuantumSecurityLevel`；CI 每次拉取官方 `bom-1.7.schema.json` + `cryptography-defs.schema.json` 校验 |
| **CycloneDX 1.6（兼容）** | **已实现并通过 CI 官方 Schema 校验** | CLI `--cbom-spec 1.6` 导出并经官方 `bom-1.6.schema.json` 校验 |
| **第三方 CBOM 导入** | **已实现（浏览器工作台）** | `/audit/` 支持导入 Trivy / CBOMkit / cdxgen 产出的 CycloneDX 1.6/1.7 `cryptographic-asset` 组件及混合 CBOM（上限 500/类、1000 总计） |
| **Markdown / HTML / PDF / CSV / JSON** | **已实现** | CLI 生成 0600 `report.json`、`cbom.cyclonedx.json`、`report.md`、零外链 `report.html`；Web `/audit/` 支持 MD 与 `window.print()` PDF；`/fleet/` 支持 MD / CSV / JSON |
| **SARIF / SPDX / SBOM** | **未实现** | 尚未支持 SARIF（GitHub Code Scanning）或 SPDX 输出 |
| **IndexedDB 本地历史** | **已实现** | `audit.astro` 使用 `updatetls_local_reports_v1` 存储历史报告并支持一键清除 |
| **零上传与完全离线** | **CLI 100% 离线；Web 端存在字体外链** | CLI 零外联；Web 端不上传报告数据且无第三方统计脚本，但 `AxnixLayout.astro` 加载了 `fonts.googleapis.com` 外部字体 |

### 7.4 真实脱敏 `report.json` 样本

完整真实脱敏样本已保存在 [SAMPLE_REPORT_REDACTED.json](./SAMPLE_REPORT_REDACTED.json)（由 `./bin/updatetls probe --out <tmp> --redact` 于 2026-12-09 在本地 Debian 13 `arm64` 环境实测生成，且额外手工将本地路径中的用户名替换为 `[REDACTED-USER]`）。核心结构节选如下：

```json
{
  "schema": "updatetls.audit.v1",
  "rulesVersion": "updatetls.rules.2026-12-09.1",
  "probeVersion": "v2.5.0",
  "goRuntime": "go1.27.0",
  "redactionMode": "full",
  "hostname": "[REDACTED-HOST]",
  "os": "Debian GNU/Linux 13 (trixie)",
  "arch": "arm64",
  "coverage": {
    "totalItems": 6,
    "observedLive": 0,
    "configured": 1,
    "capable": 4,
    "classicalOnly": 0,
    "unknown": 1
  },
  "findings": [
    {
      "id": "openssl-cli",
      "category": "System Crypto",
      "name": "System OpenSSL CLI",
      "version": "OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.5.5 27 Jan 2026)",
      "evidenceState": "capable",
      "evidenceKind": "binary_capability",
      "method": "openssl list -kem-algorithms",
      "algorithmsFound": ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768", "SECP256R1MLKEM768", "SECP384R1MLKEM1024"]
    },
    {
      "id": "config-postgres",
      "category": "Static Config",
      "name": "PostgreSQL TLS Configuration",
      "evidenceState": "configured",
      "source": "/etc/postgresql/18/main/postgresql.conf",
      "evidenceDetail": "ssl=on (postgresql.conf:109)"
    }
  ]
}
```

---

## 8. 国密与信创能力盘点

| 领域 / 项目 | 当前实际状态 | 实查详情 |
|---|---|---|
| **SM2 / SM3 / SM4** | **Partial**（仅 TLCP 线缆套件名识别 + 知识库） | `engine/pkg/tlcp/types.go` 识别 12 个 GB/T 38636 套件号（`0xe011`–`0xe05a`）；纯 Go 引擎本身不实现 SM2/SM3/SM4 加解密 |
| **SM9 / ZUC** | **Not Implemented** | 无实现、无识别 |
| **GB/T 38636 TLCP 1.1** | **Partial** | 默认静态版：`updatetls tlcp-probe` 纯 Go 线缆探测 `0x0101` ServerHello + 统计双证书数（mock 单测通过）；可选版：`//go:build cgo && tongsuo` 调用 `NTLS_client_method()` + `SSL_get_verify_result`（**尚未在真实 Tongsuo 环境下实编实测**） |
| **DTLCP / RFC 8998 (TLS 1.3 商密)** | **Not Implemented**（仅专题文档介绍） | `/gm/` 页面介绍 RFC 8998，引擎未实现 `TLS_SM4_GCM_SM3` 握手 |
| **SM2 + ML-KEM 混合密钥交换** | **Not Implemented** | 仅在 `/gm/` 页面跟踪说明 |
| **Tongsuo / GmSSL / openHiTLS** | **知识库收录 + Tongsuo 可选 CGO 源码** | 知识库收录全部 3 款（`upstream_documented`）；`scripts/build-tongsuo.sh` 面向 Tongsuo 8.4+；离线探针暂未识别主机上安装的 Tongsuo/GmSSL/openHiTLS 共享库 |
| **中国 NGCC 抗量子进展** | **知识库与标准追踪收录** | `data/standards.json` 独立收录 `china-gbt-38636-tlcp`（`2020-04-28` 发布 / `2020-11-01` 生效）与 `china-ngcc-pqc`（评估中） |
| **国产 OS（openEuler / OpenAnolis / 银河麒麟 / 统信 UOS）** | **仅 openEuler 25.03 真机实测** | `openeuler-25-03` 已在 OVH-PVE CT 261 真机实测并入库；**OpenAnolis、银河麒麟、统信 UOS 既未实测也未录入知识库** |
| **国产 CPU 架构（鲲鹏 / 飞腾 / 龙芯 / 海光）** | **arm64 / amd64 间接覆盖；LoongArch64 未发布** | 鲲鹏/飞腾可运行 `linux/arm64` 静态包，海光可运行 `linux/amd64` (`GOAMD64=v1`)；CI 与 Release **未构建 `linux/loong64`（龙芯）** |
| **国密双证书 / 密码硬件（HSM/加密机/UKey）** | **Not Implemented**（仅双证书数量计数） | 不支持 PKCS#11 / SDF / SKF 硬件接口，不解析 SM2 证书扩展用途区分签名/加密证书 |
| **国密符合性与 PQC 独立评估 & 密评自查** | **Planned / Not Implemented** | 当前仅有 `/gm/` 科普/技术专题页，尚未建立独立密评（商用密码应用安全性评估）规则集与报告维度 |

---

## 9. 安全性与隐私保护评估

### 9.1 已实施的安全控制（代码实查已生效）

| 安全领域 | 实际实施措施 | 代码位置 |
|---|---|---|
| **SSRF 防护与 DNS 重绑定** | 双层校验（Node `normalizeTargetKey` + Go `SanitizePublicTarget`）禁止裸 IP 与内网后缀；Go `ResolveAndPin()` 单次 DNS 解析（上限 16 记录），**只要任一解析 IP 落入 RFC 6890 / 保留 / 私有 / CGNAT / Link-Local / 6to4 / Teredo / IPv4-mapped IPv6 即整体 fail-closed 拒绝**；后续 TCP/QUIC/HTTP 全部直连钉死 IP，杜绝 DNS 重绑定 | `engine/pkg/probe/ssrf.go`, `src/lib/scanGate.ts` |
| **公网端口与目标限制** | 仅允许 `443, 8443, 853, 465, 993, 995` 且必须是合法公网域名；`GET /api/scan` 已禁用返回 `405` | `src/pages/api/scan.ts`, `engine/pkg/probe/ssrf.go` |
| **Cloudflare Turnstile 服务端校验** | 非 `NODE_ENV=development` 环境强制 fail-closed（缺少 `SECRET`/`SITE_KEY`/`EXPECTED_HOSTNAME` 直接拒绝）；校验 `hostname` 一致性；使用原子 SHA-256 摘要表防并发 Token 重放（5 分钟 TTL） | `src/lib/scanGate.ts:200-292` |
| **限流、并发与资源边界** | IP 滑动窗口 `15 req/min`、单 IP 单目标 `6 req/min`、全局单目标 `30 req/min`、5 分钟结果缓存（上限 500 条）、全局并发槽硬上限 `8`、请求体流式硬上限 `2 KB` + `5s` 读超时、子进程 `13.5s` 超时 + `512 KB` stdout 上限 | `src/lib/scanGate.ts`, `src/pages/api/scan.ts`, `src/lib/goBridge.ts` |
| **信任代理边界** | `TRUST_CLOUDFLARE_PROXY=true` 才采信 `CF-Connecting-IP` 且校验 `CF-Ray` 正则；`/api/v1/browser-tls` 仅当 `TRUST_TLS_EDGE_HEADERS=true` 才采信单一配置命名空间 `TRUST_TLS_EDGE_SOURCE` | `src/lib/scanGate.ts:92`, `src/pages/api/v1/browser-tls.ts` |
| **Web 安全头与防 XSS** | 全局设置 `X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy`、`Permissions-Policy`、`CSP`（禁 `object-src`/`frame-ancestors`）；所有动态前端页面（`index`/`chrome-2027`/`audit`/`project`/`fleet`/`browser`）均用 `textContent` / `createElement` 渲染，零 `innerHTML`；JSON-LD 经 `safeJsonForScript` 转义 | `src/middleware.ts`, `src/lib/safeJson.ts` |
| **文件/配置/Tar 解析安全** | 离线写入与配置解析使用 Go 1.27 `os.OpenRoot` 防路径穿越与符号链；`mcp`、`image-scan`、`fleet-summary` 均做父目录 `EvalSymlinks` 校验 + 单次 `O_NOFOLLOW\|O_NONBLOCK` 打开 + 正则文件/体积上限检查；容器 tar 扫描限制 256 MB 总解包预算、64 层、50k 条目/层；CSV 导出中和 `=+-@` 公式注入 | `engine/pkg/report/writer.go`, `host/cfgparse/rootwalk.go`, `mcp/tools.go`, `container/image_scan.go`, `report/fleet.go` |
| **发布与供应链安全** | GitHub Release 自动产出 `SHA256SUMS` 与 GitHub `actions/attest-build-provenance@v2` **SLSA 构建来源证明**；非 root 容器用户 `uid 10001` | `.github/workflows/release.yml`, `Dockerfile` |
| **MCP 威胁模型** | 仅 stdio 本地运行（无网络端口）、严格只读、拒绝未知字段与错误参数类型、禁止自动修改配置或发起任意公网扫描 | `engine/pkg/mcp/server.go`, `tools.go` |

### 9.2 尚未实施的安全措施与潜在风险（诚实披露）

1. **网络出口隔离（Egress Isolation）尚未落地**：当前在线扫描引擎与 Astro Web 服务运行在同一容器内；虽有代码级 SSRF 防护，但尚未在基础设施层做独立无内网路由的探测 Worker 或 iptables/Cilium Egress 防火墙隔离。
2. **内存限流无法跨多副本共享**：`scanGate.ts` 的限流桶、缓存与 Turnstile Token 去重表全部在单 Node 进程内存中，一旦水平扩展为多实例即失效且重启清空。
3. **CSP 包含 `script-src 'unsafe-inline'`**：因 Astro 内联 `<script define:vars>` 与静态样式需要，尚未使用 Nonce/Hash 级严格 CSP。
4. **HSTS 未在应用层设置**：需由前置反向代理/Cloudflare 下发 `Strict-Transport-Security`。
5. **Web 端离线页面的外链字体隐私边界**：`/audit/`、`/project/`、`/fleet/` 共用 `AxnixLayout.astro`，浏览器访问时会向 `fonts.googleapis.com` / `fonts.gstatic.com` 发请求（虽不携带报告数据，但对政企严格零外链审计场景构成可观测访问元数据）；建议改为自托管本地字体或为离线工作台移除外部字体。
6. **CLI `--redact` 遗漏本地用户目录名**：如第 6.3 节实测，`Finding.Source` 与 `EvidenceDetail` 中的 `/home/<username>/...` 路径未被脱敏。
7. **二进制无 Cosign / GPG 独立密钥签名**：目前仅有 GitHub SLSA Attestation 与 `SHA256SUMS`，未提供离线 GPG 签名。

---

## 10. 前端、SEO、GEO 与国际化

### 10.1 路由与双语覆盖

- **渲染模式**：全站统一 `output: 'server'`（Astro 7 Node SSR），通过 `middleware.ts` 对 `/en/*`、`/zh/*` 设置 `s-maxage=3600, stale-while-revalidate=86400` 边缘缓存。
- **全部页面路由（100% 中英双语 `/en/` 与 `/zh/` 对称）**：
  - 核心工具页（10 组 × 2 语言 = 20 页）：`/`（首页在线观测）、`/chrome-2027/`、`/matrix/`、`/generator/`、`/audit/`、`/project/`、`/browser/`、`/gm/`、`/fleet/`、`/roadmap/`（所有无语言前缀路径均做 301 重定向至 `/en/*`，根路径 `/` 按 `Accept-Language` 做 302 分流）。
  - 知识库详情页：52 项 × 2 语言 = **104 页**（`/[lang]/matrix/[slug]/`）。
  - 公共数据与发现端点（10 个）：`POST /api/scan`、`GET /api/v1/matrix`、`GET /api/v1/policies`、`GET /api/v1/browser-tls`、`GET /feeds/standards.{xml,rss,json}`、`GET /sitemap-index.xml`、`/sitemap-en.xml`、`/sitemap-zh.xml`、`GET /llms.txt`。

### 10.2 SEO / GEO 与前端工程实况

- **已落地项**：全页面 `canonical` + 双向 `hreflang`（`en` / `zh-Hans` / `x-default`）、分语言 XML Sitemap、面向 AI 爬虫的 `/llms.txt`、无第三方统计/广告脚本、移动端顶部横向滚动导航适配。
- **未测量项**：**Core Web Vitals（LCP/INP/CLS）、Lighthouse 性能/可访问性评分、首屏资源总大小（gzip）均未测量**。
- **当前 SEO / GEO 明确短板**：
  1. **缺少 `robots.txt`**（`public/robots.txt` 与 `src/pages/robots.txt.ts` 均不存在），未声明 `Sitemap:` 指向与 AI 爬虫访问策略。
  2. **JSON-LD 结构化数据覆盖不全**：仅首页、Chrome 2027 页和 Matrix 详情页输出 JSON-LD；其余 7 个核心功能页缺少 `SoftwareApplication` / `TechArticle` / `BreadcrumbList` 结构化数据。
  3. **缺少 Open Graph (`og:*`) 与 Twitter Card 标签**：分享到社交平台/技术社区无富预览卡片与 OG 图。
  4. **无原始 Markdown 内容访问端点**：除 `/llms.txt` 与 `/api/v1/*` 外，知识库详情页尚不支持 `.md` 或 `Accept: text/markdown` 协商输出。
  5. **顶部导航在 1024px–1280px 较拥挤**：导航栏已塞入 10 个药丸按钮，后续再扩模块需改为分组下拉菜单。
  6. **无障碍（a11y）审计未做**：虽有基础语义标签与 `aria-label`，但动态更新区域（扫描结果、错误提示）缺少 `aria-live="polite"`，键盘焦点管理与色对比度（浅灰 `#787878` 文本在 `#FAFAFA` 背景上）未做自动化检测。

---

## 11. 工程质量与自动化测试

### 11.1 代码规模与语言分布（精确统计，排除 `node_modules`/`dist`/`.git`）

| 文件类型 | 文件数 | 总行数 | 主要用途 |
|---|---:|---:|---|
| `.go` | 41 | 9,973 | 统一检测/审计/容器/TLCP/MCP/报告引擎与单元测试 |
| `.json` | 9 | 6,922 | `data/*.json`（含 MCP 内嵌副本）、`constraints.json`、`package.json`、`tsconfig.json` |
| `.astro` | 22 | 5,038 | 双语页面与 Axnix 布局 |
| `.ts` | 19 | 2,358 | API 路由、安全网关、配方生成器、依赖解析器、Sitemap/Feed |
| `.pem` | 1 | 2,349 | 内嵌 Chrome Root Store v45（95 根证书） |
| `.sh` | 6 | 1,348 | 发布脚本、Tongsuo 构建、Chrome Root 同步、OVH-PVE 测试脚本 |
| `.yml` / `.mjs` / `.css` / `.md` | 7 | 535 | CI/CD、校验脚本、样式、README/SKILL |
| 合计（不含 `pnpm-lock.yaml`） | **108** | **28,596** | 核心业务代码（`.go` + `.astro` + `.ts`）约 **17,369 行** |

- **`TODO` / `FIXME` / `HACK` / `XXX` 扫描结果**：**0 处**。

### 11.2 自动化测试、覆盖率与静态检查（实测结果）

- **Go 单元测试**：**32 个 `Test*` 函数**（含 `-race` 竞态检测），**全部 PASS（32/32）**，执行耗时 `< 1.1s/包`：

| Go 包 | 单测数 | 语句覆盖率（实测） | 备注 |
|---|---:|---:|---|
| `engine/pkg/host/cfgparse` | 5 | **78.8%** | Nginx/SSHD/PG 含 Usr-Merge 与分离 `auto.conf` |
| `engine/pkg/tlcp` | 3 | **76.0%** | 纯 Go TLCP 线缆探测（不含 `cgo && tongsuo` 文件） |
| `engine/pkg/report` | 5 | **74.3%** | CBOM 1.6/1.7、Diff、脱敏、原子写入、Fleet CSV 防注入 |
| `engine/pkg/host` | 3 | **72.7%** | `/proc` 合成解析、`maps` 去重、自身 ELF 检测 |
| `engine/pkg/wire` | 3 | **71.9%** | Target 校验、Mock SSH KEXINIT、Mock TLS + PG 双模式 |
| `engine/pkg/container` | 2 | **66.3%** | Docker save 双层+whiteout、symlink 拦截 |
| `engine/pkg/mcp` | 3 | **62.2%** | stdio JSON-RPC、非法参数/协议拦截、symlink 拦截 |
| `engine/pkg/probe` | 8 | **18.9%** | **明显偏低**：`host_audit.go` 与 `scanner.go` 主流程主要靠外部真实环境测试覆盖 |
| `engine/cmd/updatetls` | 0 | **0.0%** | CLI 参数分发层无单测 |

- **TypeScript / 前端自动化测试**：
  - `node scripts/validate-data.mjs`：**PASS**（数据 Schema + MCP 内嵌字节一致性）。
  - `pnpm check` (`astro check`)：**PASS**（44 文件，0 errors / 0 warnings / 0 hints）。
  - **前端单元/集成/Playwright E2E 测试套件**：**0 个入库测试文件**（目前仅靠临时命令行脚本验证，**无持久化 Vitest / Playwright 回归套件**，也不存在 ESLint/Prettier 配置）。
- **性能测试数据**：**未测量**（无扫描并发 QPS、大容器镜像扫描耗时/峰值内存、大 CBOM 渲染帧率基准）。

### 11.3 CI/CD 与真实环境验证矩阵

- **GitHub Actions CI（`.github/workflows/ci.yml`，7 个 Job，当前 `v2.5.0` 全绿）**：
  1. `Go 1.27 Engine & 4-Platform Static Build`：`go vet`、`go test -race`、4 平台交叉编译 + Linux 静态 ELF 检查、使用官方 JSON Schema 校验 CycloneDX **1.7 与 1.6** 两版 CBOM。
  2. `Air-Gapped Legacy Linux Smoke`（5 个断网 Docker 矩阵）：`rockylinux:8`、`ubuntu:20.04`、`debian:11`、`debian:13`、`alpine:3.21`（`--network=none` 运行 `probe`、验证防覆盖、验证 `--no-exec` 与 `diff`）。
  3. `Astro 7 Typecheck & SSR Build`：`validate-data.mjs` + `pnpm check` + `pnpm build`。
- **真实虚拟机 / LXC 深度对抗测试（`tests/ovh-pve/`，已于 `v2.0.3` 实测通过 12 Linux + macOS 14）**：
  - Debian 12/13、Ubuntu 24.04/26.04、Rocky Linux 9/10、Fedora 44、openSUSE Leap 16.0、Alpine 3.24、Arch Linux (OpenSSL 4.1.1)、openEuler 25.03、Devuan 5 (SysVinit)、macOS 14.8.9。
  - **注意**：`v2.1.0–v2.5.0` 新增的 `image-scan`、`fleet-summary`、`tlcp-probe` 与 `mcp` 尚未在 OVH-PVE 12 发行版集群重跑扩展版对抗套件。

### 11.4 已知 Bug、技术债与重复实现（实查清单）

1. **[Bug] `Dockerfile` 缺失 `COPY data ./data`**：导致容器镜像构建在 Stage 2 `pnpm build` 失败。
2. **[Bug/遗漏] `host/elfscan.go` 的 `CryptoHints`（BoringSSL / AWS-LC / Rustls）与 `DT_NEEDED` 未接入 `host_audit.go`**：底层已扫描提取，但主审计流程未为其产出 Finding。
3. **[数据重复] `data/*.json` 与 `engine/pkg/mcp/data/*.json` 存在双份物理副本**（因 Go `//go:embed` 不允许 `..` 上级路径），靠 `validate-data.mjs` 防止漂移。
4. **[代码重复] 脱敏/状态/Fleet 聚合逻辑在 Go 与前端 TS 中双写**：如 `fleet.astro` 与 `report/fleet.go` 各实现了一套聚合与 CSV/MD 导出逻辑；`scanGate.ts` 与 `ssrf.go` 各维护一份端口与域名正则白名单。
5. **[文案/版本漂移]**：`package.json` 版本号停留在 `0.1.0`；`audit.astro` 中文副标题仍写 `CycloneDX 1.6 CBOM`；`host_audit.go` 默认 `EngineVersion = "2.0.0-go1.27"`（依赖 `-ldflags` 覆盖）。
6. **[未验证分支]**：`adapter_tongsuo.go` 仅静态代码检查，尚未接入 Tongsuo CI 编译验证。

---

## 12. 现有开源项目与第三方组件清单

### 12.1 直接依赖 / 内嵌资源

| 项目 | GitHub / 来源 | 许可证 | 当前版本 | 在 UpdateTLS 中的作用 | 引入方式 | 风险 / 评价 |
|---|---|---|---|---|---|---|
| **Go (`crypto/tls`, `x509`, `debug/*`)** | `golang/go` | BSD-3-Clause | `1.27.0` | 核心 TLS 1.3 ML-KEM/ML-DSA、ELF/buildinfo、tar/gzip、`os.OpenRoot` | 语言标准库 | 零外部依赖优势极大 |
| **quic-go** | `https://github.com/quic-go/quic-go` | MIT | `v0.66.0` | 在线 UDP HTTP/3 QUIC 实时 PQC 握手探测 | 直接 Go 依赖 | 唯一第三方 Go 依赖，体积增量可控（+~0.6MB 压缩包） |
| **Chrome Root Program** | `https://github.com/GoogleChrome/chromerootprogram` & Chromium `root_store.textproto` | BSD-3-Clause | Store v45 (2026-12-09) | 内嵌 95 个信任锚与 44 个约束，支撑 Chrome 2027 检测 | 数据快照内嵌 | 需建立定期自动更新机制 |
| **Astro / @astrojs/node** | `https://github.com/withastro/astro` | MIT | `7.4.14` / `11.1.15` | 双语 SSR Web 网站与 API 网关 | 直接 npm 依赖 | 极轻量，构建 350ms |
| **Tailwind CSS v4** | `https://github.com/tailwindlabs/tailwindcss` | MIT | `4.3.5` | UI 样式系统 | 直接 npm 依赖 | 无风险 |
| **CycloneDX Specification** | `https://github.com/CycloneDX/specification` | Apache-2.0 | `1.7` & `1.6` | 官方 JSON Schema 规范（CI 在线拉取校验） | 协议标准遵循（自研序列化） | 未引入 `cyclonedx-go` SDK，自行维护结构体（存在字段遗漏风险，但避免了大依赖） |

### 12.2 仅参考设计 / 兼容格式 / 规划参考的开源项目

| 项目 | GitHub URL | 许可证 | 与 UpdateTLS 的关系 | 是否存在重复造轮子 |
|---|---|---|---|---|
| **TLSRef (`configurator` / `data`)** | `https://github.com/tlsref/configurator` | MPL-2.0 | 仅参考其“安全策略与代码分离”理念设计了 `data/tls-policies.json` | 轻度自研（聚焦 PQC 组与防炸机 Diff，TLSRef 偏传统密码套件） |
| **Tongsuo (铜锁)** | `https://github.com/Tongsuo-Project/Tongsuo` | Apache-2.0 | 编写了可选 CGO 适配器 `adapter_tongsuo.go` 与构建脚本（未合入默认二进制） | 无重复造轮子（正确选择复用成熟国密库） |
| **Trivy** | `https://github.com/aquasecurity/trivy` | Apache-2.0 | `/audit/` 兼容导入 Trivy 输出的 CycloneDX CBOM；另自研了轻量 `image-scan` | `image-scan` 在镜像解包与包发现上能力远弱于 Trivy/Syft，若继续做深易重复造轮子 |
| **CBOMkit / cdxgen** | `https://github.com/cbomkit/cbomkit` · `CycloneDX/cdxgen` | Apache-2.0 | `/audit/` 兼容导入其 CBOM 输出；`/project/` 自研了轻量 6 清单解析器 | `/project/` 属极简零后端浏览器解析，不可替代 CBOMkit 源码静态分析 |
| **testssl.sh / SSLyze** | `testssl/testssl.sh` · `nabla-c0d3/sslyze` | GPL-2.0 / AGPL-3.0 | 仅设计参考，零代码复用（避免 GPL/AGPL 传染） | 无（UpdateTLS 聚焦 PQC + Chrome 2027，不做全量传统 TLS 漏洞扫描） |
| **pqc-readiness** | `https://github.com/aclater/pqc-readiness` | MIT | 竞品与设计参考（聚焦主机审计与 CBOM） | 赛道高度重合（见第 13 节） |
| **PQCA wg-readiness-tracking** | `https://github.com/PQCA/wg-readiness-tracking` | Apache-2.0 | 知识库对标参考，尚未双向同步数据 | 知识库有重合，但 UpdateTLS 增加了发行版踩坑与真机实证 |
| **ZLint / Syft / osquery / Lynis / endoflife.date / GmSSL / openHiTLS** | 各官方仓库 | Apache-2.0 / MIT / GPL-3.0 / MulanPSL-2.0 | 仅作为架构参考或知识库收录条目，**尚未集成代码或 API** | 若后续做复杂 X.509 规范审计（ZLint）或完整容器 SBOM（Syft）应优先复用而非自写 |

---

## 13. 产品竞争力现状（客观评估）

### 13.1 当前最有价值的 5 项能力

1. **单一静态 `CGO_ENABLED=0` Go 1.27 离线主机探针（`updatetls probe`）**：能在 Rocky 8 / Ubuntu 20.04 / Debian 11 / SysVinit / Alpine 等老旧离线系统零依赖运行，同时结合 `/proc`、Go `buildinfo`、安全静态配置解析（含 PG 18 `auto.conf`、openSUSE Usr-Merge SSH）与本地回环 TLS/SSH/PG 实时握手，并输出通过官方 Schema 校验的 CycloneDX 1.7 CBOM。
2. **Chrome 2027 ECDSA P-256 CA 信任路径专项检测（`/chrome-2027/`）**：直击 2027-03-15 迫切合规窗口，通过内嵌 Chrome Root Store v45 真实构建 `VerifiedChains` 并识别 44 个受限根，比泛 PQC 评分工具更具紧迫获客价值。
3. **在线 TCP + UDP HTTP/3 QUIC 真实 PQC 观测**：用单次钉死 IP 同时实测 TCP 混合/纯 `MLKEM1024`、线缆 ClientHello 体积/HRR 以及 UDP QUIC `h3` 协商与独立证书验签。
4. **防炸机配置生成器（`/generator/`）**：把真实 OVH-PVE 踩坑经验（如 PG 17 `OBJ_sn2nid` 锁定、openSUSE 16 策略门控、OpenSSL 3.0 不可设 ML-KEM）编码进 4 策略 × 10 发行版规则，fail-closed 拒绝危险配置。
5. **零上传浏览器本地工作台（`/audit/` + `/fleet/`）+ 8 工具只读 MCP Server**：兼顾政企零数据外泄诉求与新一代 AI Coding/Ops 工作流。

### 13.2 差异化 vs 重合 vs 尚未形成壁垒的模块

- **核心差异化**：把“在线公网观测 → Chrome 2027 → 发行版实证知识库 → 防炸机配置 Diff → 离线主机实测 → Before/After Diff → 零上传 Fleet 汇总 → 只读 MCP”串联为**统一数据格式与零依赖工具链**。
- **与开源项目高度重合**：在线域名 PQC 检测（与 PQProbe/CheckPQC/PQCScanX 重合）、Linux 主机基础盘点（与 `aclater/pqc-readiness` 重合）、镜像层扫描（远不如 Trivy/Syft 完整）。
- **尚未形成技术壁垒**：52 项知识库体量仍小且 30 项缺真机实测；840 套配置组合尚无公开自动化 CI 实测徽章；`standards.json` 仅 8 条人工条目。
- **“展示效果好，但实际检测深度有限”的模块（诚实点名）**：
  - **`/project/`（项目依赖审计）**：UI 体验流畅且支持 CBOM 1.7 导出，但底层仅靠轻量正则/JSON 识别 ~25 个密码学包，无源码调用链分析，不能与 CBOMkit/CodeQL 相提并论。
  - **`/gm/` & `tlcp-probe`**：专题页信息结构完整，但 CGO/Tongsuo 尚未实编实测，纯 Go 仅到 ServerHello 线缆识别层，离真实密评工具差距较大。
  - **`/browser/`**：页面诚实度满分（绝不按 UA 造假），但因未挂真实 OpenSSL 3.5 反代上线，独立部署时默认仅显示 `unverified_proxy_missing`。
  - **`image-scan`**：作为无 Docker 依赖的轻量 OpenSSL/Go 镜像快速筛查很有巧思，但对 Java/Python/Node/Rust 容器与 distroless 镜像覆盖有限。

### 13.3 长期资产、独立开源与商业化潜力

- **最具长期复利价值的数据资产**：① 经过真机/CI 实测背书的 **PQC 发行版/软件兼容数据库（`data/pqc-matrix.json`）**；② 关联公开 CI 实测证据的 **PQC 安全配置配方库（`data/tls-policies.json`）**。
- **适合独立开源的模块**：`updatetls` Go CLI（核心基础设施引擎）与未来的机器可读 `pqc-data` 数据集。
- **具备企业商业化潜力的模块**：持续多主机/多域名监控告警、合规审计报告（NIST IR 8547 / UK NCSC / EU CRA / 国密密评）、CI 自动化配置实测与企业私有化支持（当前产品刻意保持纯免费开源建立信任）。

### 13.4 距离正式公开发布的阻塞障碍

1. **修复 `Dockerfile` 缺失 `COPY data ./data`** 并验证完整 Docker 镜像构建与运行。
2. **补齐 `robots.txt`、OG Meta 标签、全页 JSON-LD 及本地化字体**（消除离线页面的外部字体请求）。
3. **生产安全基础设施就位**：配置真实 Cloudflare Turnstile 密钥、独立无内网路由的探测出口隔离、Nginx/Cloudflare 反代透传 `$ssl_curve` 供 `/browser/` 真实生效、以及多实例限流存储（如 Redis 或 Cloudflare Rate Limiting）。
4. **把 `elfscan.go` 已解析的 BoringSSL/Rustls `CryptoHints` 真正输出到主机报告**，并脱敏 `--redact` 下的 `/home/<user>` 路径。

---

## 14. 开发路线图及待解决问题（按优先级）

| 优先级 | 任务项 | 当前状态 | 尚缺工作与实现难点 | 预期价值 | 可复用开源项目 | 架构影响 |
|---|---|---|---|---|---|---|
| **P0** | 修复 `Dockerfile`、`robots.txt`、`audit.astro` 文案漂移及 `--redact` 用户路径脱敏 | 未修复 | 1 小时级工程修补 | 解除容器发布与隐私/SEO 阻塞 | 无 | 极低 |
| **P0** | 生产部署出口隔离 + 真实 Nginx/CF 反代验证 `/browser/` + Turnstile 联调 | 未实施 | 需独立隔离网络/Worker 与反代实测 | 保障公网扫描不被滥用且 `/browser/` 真实可用 | Cloudflare Turnstile / Nginx 1.28+ | 中（部署拓扑） |
| **P0** | 接入 `elfscan.go` 的 BoringSSL/AWS-LC/Rustls 与 `DT_NEEDED` Finding + 提升 `pkg/probe` 单测覆盖率（当前 18.9%） | 部分实现 | 补充 mock Linux 宿主与 mock TLS 服务单测 | 真正落地方案核心卖点“识别独立密码库应用” | 无 | 低 |
| **P1** | 配置生成器 CI 容器自动实测矩阵（Nginx/Apache/HAProxy/PG/OpenSSH） | 未实现 | 用 GitHub Actions + Docker/Testcontainers 自动验证语法、启动、PQC 握手与回退，产出可追溯 CI 链接 | 形成竞品极难抄袭的实测壁垒 | Testcontainers Go / TLSRef | 中 |
| **P1** | 知识库数据模型升级（机器可读版本区间 + 发行版包映射 + CLI 消费） | Partial | 参考 OSV/endoflife.date 重构版本字段，使离线探针自动查表判别而非硬编码 | 让知识库成为跨工具权威数据源 | OSV / endoflife.date / Repology | 中 |
| **P1** | 引入 Playwright 前端 E2E + Vitest 单测（覆盖 `/audit/`、`/project/`、`/fleet/`、`/generator/`） | Not Implemented | 补齐前端零测试空白 | 防止工作台 CBOM/Diff 逻辑回归 | Playwright / Vitest | 低 |
| **P1** | 扩展离线探针静态配置与本地协议探测（Apache/HAProxy/MySQL/Redis/SMTP STARTTLS） | Not Implemented | 分别实现协议升级帧与配置解析器 | 覆盖更多真实生产服务 | `testssl.sh` 协议逻辑参考 | 中 |
| **P2** | 真实 Tongsuo 8.4 CI 编译与国密 TLCP 1.1 + RFC 8998 实网测试；增补国产 OS（麒麟/UOS/Anolis）与 `linux/loong64` 构建 | Partial | 搭建 Tongsuo 编译镜像与真实国密测试靶场 | 巩固中文政企/信创差异化 | Tongsuo / openHiTLS | 中 |
| **P2** | 引入 CycloneDX 官方 Go SDK 或补齐 SARIF 导出、CT/SCT 解析器（真正校验 Chrome 44 受限根） | Not Implemented | 解析 X.509 Embedded SCT / TLS SCT 扩展并与 `sct_not_after_sec` 比对 | 消除 `constrained_verified` 不确定性，打通 GitHub Security | `CycloneDX/cyclonedx-go`、`certificate-transparency-go`、`zlint` | 中 |
| **P2** | 离线报告状态模型升级为独立 `Capability × Activation × Evidence` 三维 + 引入 `unsupported`/`not_applicable` | Partial | 需保持 `updatetls.audit.v1` 向后兼容（或升 `v2`） | 提高复杂主机/容器合规报告严谨度 | 无 | 中高 |
| **P3** | 深化容器/代码扫描集成（优先消费 Trivy/Syft/CBOMkit 输出而非重造轮子） | Partial | 设计统一的外部扫描器导入与联动 CLI | 避免陷入高维护成本的包生态解析泥潭 | Trivy / Syft / CBOMkit | 低 |
| **P3** | 自托管多主机持续监控控制台 / MSP 历史趋势（可选服务端形态） | Planned | 仅在开源社区起量后评估，需引入 SQLite/PG 与可选认证 | 探索企业级商业化 | 无 | 高 |

---

## 15. 给外部评审 AI 的独立评估问题清单（22 题）

请结合以上真实代码现状，重点独立评估以下问题：

1. **竞品定位**：截至 2026 年底，与 `aclater/pqc-readiness`、`soqucoin-labs/pqcat`、`quantakrypto/pqc-tools`、`CBOMkit`、`Trivy CBOM`、`TLSRef` 相比，UpdateTLS 的差异化是否足够清晰，还是存在“功能摊子铺太广、单点深度不足”的风险？
2. **技术路线边界**：坚持 100% 纯 Go 1.27 (`CGO_ENABLED=0`) 单二进制路线，在面对 RFC 8998 国密 TLS 1.3、TLCP 双证书、非标准 TLS 1.0–1.2 审计、以及硬件密码模块（PKCS#11/HSM）时，能力天花板在哪里？是否应继续坚持纯 Go 为核心、以独立插件/子进程集成 Tongsuo 或其他引擎？
3. **Go vs Rust 重评估**：目前引擎代码约 1 万行 Go（静态包 3.5–4.0 MB，零 glibc 依赖），是否还有任何充分理由在未来部分或全部迁移至 Rust？
4. **重复造轮子警示**：`image-scan`（容器 tar 扫描）和 `/project/`（6 清单依赖审计）在功能深度上远逊于 Trivy / Syft / CBOMkit。应该继续投入自研，还是明确定位为“零依赖快速筛查器”并主推导入 Trivy/Syft/CBOMkit CBOM？
5. **CycloneDX 序列化**：当前 `cbom.go` 为零依赖自研 JSON 序列化（已通过 1.7/1.6 官方 Schema CI 校验），随着 CycloneDX 规范演进，是否值得改用官方 `CycloneDX/cyclonedx-go`？
6. **Chrome 2027 检测的准确性与爆款潜力**：当前内嵌 Chrome Root Store v45（95 根 + 44 受限根）但未解析 SCT 时间戳，在实际公网扫描中命中 `constrained_verified` 的比例有多高？是否值得优先引入 `certificate-transparency-go` 实现真正的 SCT 校验？
7. **在线检测误报/漏报**：单 IP 钉死探测、单区域出口、以及纯 `MLKEM1024` 遇到静默丢包/RST 时的判定逻辑，在真实复杂生产 CDN（如多云 DNS、Anycast、WAF）下存在哪些系统性误差？
8. **配置生成器可信度**：840 套组合中只有部分经真实容器验证，且规则逻辑硬编码在 `configRecipes.ts` 中。应如何借鉴 `tlsref/configurator` 重构为声明式模板 + 公开 CI 自动化实测矩阵？
9. **知识库数据模型演进**：当前 `data/pqc-matrix.json` 版本字段是自然语言字符串，无法被 Go 探针自动消费。应设计成怎样的 Schema（参考 OSV / `endoflife.date` / `PQCA/wg-readiness-tracking`）才能支撑 500+ 条目和社区 PR？
10. **知识库拆仓时机**：现阶段保留单仓 `data/` 并双写到 `engine/pkg/mcp/data/`，何时（在什么社区/调用指标下）拆分为独立开源仓库 `updatetls/pqc-data` 最合理？
11. **主机探针盲区**：当前离线探针不查 `dpkg`/`rpm`/`apk` 数据库、仅解析 Nginx/OpenSSH/PG 配置文件、且 `elfscan.go` 的 BoringSSL/Rustls 提示尚未输出 Finding。面向真实企业 Linux 运维，接下来最应该补齐哪 3 项主机检测能力？
12. **报告状态模型**：当前单一 `evidenceState`（5 态）与规划中的 `Capability × Activation × Evidence` 三维正交模型之间，哪个对一线运维和合规审计人员更清晰实用？升级模型是否会过度复杂化 UI？
13. **国密与信创投入产出比**：当前国密仅完成了 `/gm/` 专题与未实测的 Tongsuo CGO 骨架，缺少国产 OS 实测与 `loong64` 构建。在个人/小团队精力有限的前提下，国密与信创应该继续深耕，还是收缩为知识库跟踪 + 仅在有明确企业需求时推进？
14. **EU CRA / NIS2 / CNSA 2.0 合规缺口**：除 NIST IR 8547、Chrome 2027、UK NCSC 与中国 NGCC 外，2027–2030 年欧盟 CRA、BSI、ANSSI、CNSA 2.0 哪些标准最值得优先纳入标准跟踪中心与策略模板？
15. **公网安全架构**：当前在线扫描与 Astro Web 同进程/同容器运行且内存限流，正式公开发布前，最低成本且工程上站得住脚的出口隔离与抗滥用架构应该怎么设计？
16. **零上传隐私承诺的严格性**：浏览器工作台加载 Google Fonts 是否会损害政企安全人员对“零上传/完全离线”的信任？是否应全面自托管字体并提供单文件离线 HTML 工作台下载？
17. **MCP 与 Agent Skills 的真实产品价值**：内置 8 个只读工具的 `updatetls mcp` 与 `SKILL.md` 是否真的能成为开发者获客与留存渠道？有哪些高频 AI Ops 场景是当前 8 个工具还覆盖不到的（同时又不突破只读安全底线）？
18. **功能做减法**：现有 10 个顶层导航模块（在线观测、Chrome 2027、兼容矩阵、配置参考、离线探针、项目依赖、浏览器检测、国密 TLCP、多主机汇总、标准跟踪）是否存在导航过载与认知分散？哪些模块应当合并、降级到二级入口或暂缓维护？
19. **SEO / GEO 获客策略**：在当前缺少 `robots.txt`、OG 图、全页 JSON-LD 与深度实测案例文章的情况下，如何结合 Linux 发行版文档站矩阵，避免被 Google 判定为程序化薄内容（pSEO），把“Chrome 2027 + PQC 兼容矩阵 + 配置生成器”做成稳定自然流量入口？
20. **测试策略短板**：当前 `pkg/probe` 单测覆盖率 18.9%、前端 0 持久化自动化测试、`Dockerfile` 漏拷贝 `data/`。在正式对外推广前，最小必要测试金字塔应如何补齐？
21. **商业化路径评估**：产品目前定位纯免费开源、免登录。如果未来探索变现，**托管版持续监测 + 告警 SaaS**、**企业合规审计/私有化控制台**、还是 **围绕知识库与探针的专业技术服务/MSP 授权** 最具可行性？
22. **成为基础设施级项目的潜力**：客观判断 UpdateTLS 目前距离“后量子领域的 Can I Use + TLSRef + Lynis”有多远？未来 6 个月最关键的 3 个决策应该是什么？
