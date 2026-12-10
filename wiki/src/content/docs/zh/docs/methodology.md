---
id: methodology
kind: about
status: published
title: 证据模型与版本区间方法论
description: 说明 UpdateTLS 如何严格区分底层能力、配置启用与实时握手验证，如何从双语 Markdown 知识库单一数据源编译至 Go 探针与 MCP 工具，以及如何保守处理发行版回移补丁。
summary: UpdateTLS 知识库的每一篇条目都是自带 YAML 结构化 Frontmatter 的双语 Markdown 文档，由编译器确定性生成 JSON 规则，同时驱动 Go 离线探针、MCP 工具、REST API 与双语 Wiki。
evidence: official
aliases:
  - 方法论
  - 证据模型
  - 单一数据源
lastReviewed: 2026-12-10
translatedFrom: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: debian-13
  - type: related
    target: openssh
sources: []
---

## 单一数据源架构（Single Source of Truth）

位于 `wiki/src/content/docs/{en,zh}/docs/<topic>/<slug>.md` 的每一篇软件条目，同时承载面向工程师的深度文档与机器可读的 `versionRanges` 版本区间规则。

在构建期，`scripts/build-kb.mjs` 会校验全部 104 篇双语文档（检查 Wiki 双链、上游来源引用、`productFamily` 唯一归属与 Schema 完整性），并确定性编译输出同一份 `data/pqc-matrix.json`，直接驱动四个消费端：

- **Go 离线探针（`updatetls probe` 与 `updatetls check-version`）**：零依赖静态单文件二进制，评估主机 dpkg/RPM/APK 软件包与容器层。
- **MCP Server（`evaluate_software_version`）**：为 AI 编程与运维 Agent 提供结构化的 PQC 版本判定工具。
- **同源 REST API（`/api/v1/check-version`）**：驱动内嵌在知识库文档页中的实时版本判定小组件。
- **双语 Starlight Wiki（`/[lang]/docs/`）**：支持 Pagefind 中英文离线全文检索、A–Z 索引、知识关系图谱与 `.md` 纯文本副本。

## 严格分离：能力（Capability）、启用（Activation）与实测证据（Live Evidence）

版本区间匹配**仅能证明底层软件具备对应算法能力**（`capabilityStatus: inferred`），绝不等同于线上已生效（`activationStatus: unknown`）。

| 维度 | 回答的问题 | UpdateTLS 验证方式 |
| --- | --- | --- |
| **版本底层能力** | 该软件/密码库版本是否包含 FIPS 203/204 实现？ | 机器可读 `versionRanges` 规则（`default_enabled` / `capable` / `possible_backport` / `interim` / `conditional` / `unsupported` / `unknown`） |
| **配置启用状态** | 管理员是否在配置文件中开启或限制了后量子密钥交换组？ | 主机离线探针解析配置（`nginx.conf`、`sshd_config`、`postgresql.conf`、`Caddyfile`） |
| **真实线缆握手** | 监听端口是否真实协商出 `X25519MLKEM768` / `MLKEM1024` / `mlkem768x25519-sha256`？ | 实时 TLS 1.3 / QUIC / SSH / STARTTLS / Tongsuo TLCP 握手实测 |

## 发行版 Epoch、回移补丁与预发布版本的保守处理

Linux 发行版经常将安全补丁或密码能力回移（Backport）到较旧的上游版本号中（例如 RHEL 9 的 OpenSSL 3.0.7 / 3.2.2 或 Debian 安全修订版）。

1. **Epoch 剥离与多版本体系解析**：`1:9.9p1-2`（OpenSSH）、`3.5.0-1deb13u1`（OpenSSL/Debian）、`go1.24.0` / `go1.24rc1`（Go）均采用专属解析器，并在 Go 与 TypeScript 中共用 36 条跨语言一致测试用例（`tests/fixtures/version-ranges/cases.json`）。
2. **预发布与发行版修订区分**：`3.5.0-alpha1` 或 `1.24rc1` 严格小于正式版 `3.5.0` / `1.24.0`；而 `3.5.0-1deb13u1`、`9.9p1-2` 会被准确识别为正式版的发行版打包修订号。
3. **回移补丁保守降级**：对于存在下游回移补丁的企业发行版，引擎返回 `possible_backport`（`evidenceState: unknown`），提示结合运行时握手或 `openssl list -kem-algorithms` 确认，杜绝误判。
