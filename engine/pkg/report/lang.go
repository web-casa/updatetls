package report

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// ParseLang normalizes a --lang flag value ("auto", "zh", "en") into canonical "zh" or "en".
// "auto" (or empty) inspects LC_ALL, LC_MESSAGES, and LANG environment variables and falls back to "en".
func ParseLang(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "", "auto":
		return detectEnvLang(), nil
	case "zh", "zh-cn", "zh-hans", "zh_cn":
		return "zh", nil
	case "en", "en-us", "en_us":
		return "en", nil
	default:
		return "", fmt.Errorf("unknown --lang value %q (allowed: auto, zh, en)", raw)
	}
}

func detectEnvLang() string {
	for _, key := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		val := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
		if val == "" || val == "c" || val == "posix" {
			continue
		}
		if strings.HasPrefix(val, "zh") {
			return "zh"
		}
		return "en"
	}
	return "en"
}

// NormalizeLang safely normalizes an internal language option, defaulting to "en".
func NormalizeLang(raw string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "zh" || strings.HasPrefix(v, "zh-") || strings.HasPrefix(v, "zh_") {
		return "zh"
	}
	return "en"
}

// CanonicalEvidenceState maps any EvidenceState string through an explicit allowlist
// so CSS classes, filter keys, and KPI buckets never interpolate untrusted tokens.
func CanonicalEvidenceState(state string) string {
	switch strings.TrimSpace(state) {
	case "observed_live":
		return "observed_live"
	case "configured":
		return "configured"
	case "capable":
		return "capable"
	case "classical_only":
		return "classical_only"
	default:
		return "unknown"
	}
}

// FindingSeverityRank returns a deterministic sort rank (lower = higher risk) aligned with
// sarifLevelAndKind: explicit policy non_compliant first, then classical_only, then unknown/review,
// followed by capable, configured, and observed_live.
func FindingSeverityRank(f AuditFinding) int {
	if f.EvidenceModel != nil {
		if f.EvidenceModel.PolicyResult == "non_compliant" {
			return 0
		}
		if f.EvidenceModel.PolicyResult == "compliant" {
			return 5
		}
	}
	switch CanonicalEvidenceState(f.EvidenceState) {
	case "classical_only":
		return 1
	case "unknown":
		return 2
	case "capable":
		return 3
	case "configured":
		return 4
	case "observed_live":
		return 5
	default:
		return 2
	}
}

// IsHighRiskFinding reports whether a finding requires priority upgrade attention
// (matches SARIF fail conditions: policy non_compliant, or classical_only unless explicitly policy-compliant).
func IsHighRiskFinding(f AuditFinding) bool {
	if f.EvidenceModel != nil {
		if f.EvidenceModel.PolicyResult == "non_compliant" {
			return true
		}
		if f.EvidenceModel.PolicyResult == "compliant" {
			return false
		}
	}
	return CanonicalEvidenceState(f.EvidenceState) == "classical_only"
}

// ReportTone derives the overall 3-tone executive status ("red", "amber", "green").
func ReportTone(r *HostAuditReport) string {
	if r == nil {
		return "amber"
	}
	if r.Coverage.ClassicalOnly > 0 {
		return "red"
	}
	for _, f := range r.Findings {
		if IsHighRiskFinding(f) {
			return "red"
		}
	}
	if r.Coverage.Unknown > 0 || r.Coverage.TotalItems == 0 {
		return "amber"
	}
	return "green"
}

// StateDisplayLabel returns the localized display label for a canonical evidence state.
func StateDisplayLabel(state, lang string) string {
	st := CanonicalEvidenceState(state)
	if NormalizeLang(lang) == "zh" {
		switch st {
		case "observed_live":
			return "已实测后量子"
		case "configured":
			return "已配置"
		case "capable":
			return "具备能力（待激活）"
		case "classical_only":
			return "仅传统加密（需升级）"
		default:
			return "待核验"
		}
	}
	switch st {
	case "observed_live":
		return "Observed Live PQC"
	case "configured":
		return "Configured"
	case "capable":
		return "Capable (Verify Live)"
	case "classical_only":
		return "Classical Only (Upgrade)"
	default:
		return "Unknown / Needs Review"
	}
}

// StatePrintTag returns an ASCII non-color marker for B&W print and accessibility.
func StatePrintTag(state string) string {
	switch CanonicalEvidenceState(state) {
	case "classical_only":
		return "[!]"
	case "observed_live":
		return "[OK]"
	case "configured":
		return "[CFG]"
	case "capable":
		return "[CAP]"
	default:
		return "[?]"
	}
}

// SanitizeTerm strips ANSI/CSI/OSC escape sequences and C0/C1 control characters
// from untrusted report strings before terminal printing, preventing terminal spoofing.
func SanitizeTerm(s string, maxLen int) string {
	var b strings.Builder
	b.Grow(len(s))
	runes := []rune(s)
	n := len(runes)
	count := 0
	for i := 0; i < n; i++ {
		r := runes[i]
		// Strip ANSI ESC sequences (CSI: ESC [ ... final byte; OSC: ESC ] ... BEL or ST)
		if r == 0x1b {
			if i+1 < n && runes[i+1] == '[' {
				i += 2
				for i < n && (runes[i] < 0x40 || runes[i] > 0x7e) {
					i++
				}
				continue
			}
			if i+1 < n && runes[i+1] == ']' {
				i += 2
				for i < n {
					if runes[i] == 0x07 {
						break
					}
					if runes[i] == 0x1b && i+1 < n && runes[i+1] == '\\' {
						i++
						break
					}
					i++
				}
				continue
			}
			continue
		}
		if r == '\r' || r == '\n' || r == '\t' {
			r = ' '
		}
		if !unicode.IsPrint(r) {
			continue
		}
		if maxLen > 0 && count >= maxLen {
			b.WriteRune('…')
			break
		}
		b.WriteRune(r)
		count++
	}
	return strings.TrimSpace(b.String())
}

// RenderTerminalSummary formats a human-readable bilingual 3-tone probe summary with
// direct high-risk finding highlights and zero ANSI injection from untrusted fields.
func RenderTerminalSummary(r *HostAuditReport, lang string, useColor bool, outDir string, formats []string) string {
	if r == nil {
		return ""
	}
	zh := NormalizeLang(lang) == "zh"

	color := func(code, text string) string {
		if !useColor {
			return text
		}
		return "\x1b[" + code + "m" + text + "\x1b[0m"
	}
	bold := func(text string) string { return color("1", text) }
	dim := func(text string) string { return color("2", text) }

	tone := ReportTone(r)
	var b strings.Builder

	// 1. Header & 3-tone executive verdict banner
	if zh {
		fmt.Fprintf(&b, "%s %s\n", bold("UpdateTLS 离线主机探针"), dim(fmt.Sprintf("(%s, 脱敏=%s)", SanitizeTerm(r.GoRuntime, 32), SanitizeTerm(r.RedactionMode, 24))))
		fmt.Fprintf(&b, "主机: %s | 系统: %s (%s/%s)\n",
			SanitizeTerm(r.Hostname, 96), SanitizeTerm(r.OS, 64), SanitizeTerm(r.Kernel, 48), SanitizeTerm(r.Arch, 24))
	} else {
		fmt.Fprintf(&b, "%s %s\n", bold("UpdateTLS Offline Probe"), dim(fmt.Sprintf("(%s, redaction=%s)", SanitizeTerm(r.GoRuntime, 32), SanitizeTerm(r.RedactionMode, 24))))
		fmt.Fprintf(&b, "Host: %s | OS: %s (%s/%s)\n",
			SanitizeTerm(r.Hostname, 96), SanitizeTerm(r.OS, 64), SanitizeTerm(r.Kernel, 48), SanitizeTerm(r.Arch, 24))
	}

	var highRisk []AuditFinding
	for _, f := range r.Findings {
		if IsHighRiskFinding(f) {
			highRisk = append(highRisk, f)
		}
	}
	sort.SliceStable(highRisk, func(i, j int) bool {
		return FindingSeverityRank(highRisk[i]) < FindingSeverityRank(highRisk[j])
	})

	switch tone {
	case "red":
		if zh {
			fmt.Fprintf(&b, "%s\n", color("1;31", fmt.Sprintf("[!] 发现 %d 项高危/仅传统加密配置，建议优先升级至后量子混合密钥交换 (X25519MLKEM768)", len(highRisk))))
		} else {
			fmt.Fprintf(&b, "%s\n", color("1;31", fmt.Sprintf("[!] %d high-risk / classical-only finding(s) detected — prioritize upgrading to hybrid PQC (X25519MLKEM768)", len(highRisk))))
		}
	case "amber":
		if r.Coverage.TotalItems == 0 {
			if zh {
				fmt.Fprintf(&b, "%s\n", color("1;33", "[?] 未发现可审计的加密组件或监听服务（可指定 --target 探测本地端口）"))
			} else {
				fmt.Fprintf(&b, "%s\n", color("1;33", "[?] No auditable cryptographic components or listeners discovered (pass --target to probe local ports)"))
			}
		} else if zh {
			fmt.Fprintf(&b, "%s\n", color("1;33", fmt.Sprintf("[?] 未发现明确传统加密降级，但有 %d 项待核验（可使用 --target 实测本地端口）", r.Coverage.Unknown)))
		} else {
			fmt.Fprintf(&b, "%s\n", color("1;33", fmt.Sprintf("[?] No classical-only downgrade observed, but %d item(s) need verification (use --target for live loopback checks)", r.Coverage.Unknown)))
		}
	default:
		if zh {
			fmt.Fprintf(&b, "%s\n", color("1;32", "[OK] 已探测组件均具备后量子能力或已实测启用后量子加密"))
		} else {
			fmt.Fprintf(&b, "%s\n", color("1;32", "[OK] All discovered components are PQC-capable, configured, or verified live"))
		}
	}

	// 2. Coverage summary
	if zh {
		fmt.Fprintf(&b, "覆盖统计: %s · %s · %s · %s · %s (共 %d 项)\n",
			color("32", fmt.Sprintf("%d 已实测后量子", r.Coverage.ObservedLive)),
			color("36", fmt.Sprintf("%d 已配置", r.Coverage.Configured)),
			color("34", fmt.Sprintf("%d 具备能力", r.Coverage.Capable)),
			color("31", fmt.Sprintf("%d 仅传统加密", r.Coverage.ClassicalOnly)),
			color("33", fmt.Sprintf("%d 待核验", r.Coverage.Unknown)),
			r.Coverage.TotalItems,
		)
	} else {
		fmt.Fprintf(&b, "Coverage: %s · %s · %s · %s · %s (Total %d)\n",
			color("32", fmt.Sprintf("%d Observed Live", r.Coverage.ObservedLive)),
			color("36", fmt.Sprintf("%d Configured", r.Coverage.Configured)),
			color("34", fmt.Sprintf("%d Capable", r.Coverage.Capable)),
			color("31", fmt.Sprintf("%d Classical", r.Coverage.ClassicalOnly)),
			color("33", fmt.Sprintf("%d Unknown", r.Coverage.Unknown)),
			r.Coverage.TotalItems,
		)
	}

	// 3. Direct listing of high-risk findings (up to 8 in terminal to keep output scannable)
	if len(highRisk) > 0 {
		b.WriteString("\n")
		if zh {
			fmt.Fprintf(&b, "%s\n", bold("优先修复项:"))
		} else {
			fmt.Fprintf(&b, "%s\n", bold("Priority Findings:"))
		}
		limit := len(highRisk)
		if limit > 8 {
			limit = 8
		}
		for i := 0; i < limit; i++ {
			f := highRisk[i]
			printTag := StatePrintTag(f.EvidenceState)
			label := SanitizeTerm(LocalizeEvidenceLabel(f.EvidenceLabel, lang), 80)
			if f.EvidenceModel != nil && f.EvidenceModel.PolicyResult == "non_compliant" {
				printTag = "[!]"
				if zh {
					label = "策略不合规 · " + label
				} else {
					label = "Policy Non-Compliant · " + label
				}
			}
			tag := color("1;31", printTag)
			name := SanitizeTerm(LocalizeFindingName(f.Name, lang), 80)
			rem := SanitizeTerm(LocalizeRemediation(f.Remediation, lang), 180)
			if f.Endpoint != "" {
				fmt.Fprintf(&b, "  %s %s (%s) — %s\n", tag, bold(name), SanitizeTerm(f.Endpoint, 64), label)
			} else {
				fmt.Fprintf(&b, "  %s %s — %s\n", tag, bold(name), label)
			}
			if rem != "" {
				if zh {
					fmt.Fprintf(&b, "      %s %s\n", dim("建议:"), rem)
				} else {
					fmt.Fprintf(&b, "      %s %s\n", dim("Next:"), rem)
				}
			}
		}
		if len(highRisk) > limit {
			if zh {
				fmt.Fprintf(&b, "  %s\n", dim(fmt.Sprintf("... 另有 %d 项，请查看离线 HTML 报告获取完整清单", len(highRisk)-limit)))
			} else {
				fmt.Fprintf(&b, "  %s\n", dim(fmt.Sprintf("... and %d more — open report.html for full details", len(highRisk)-limit)))
			}
		}
		if zh {
			fmt.Fprintf(&b, "  %s %s\n", dim("配置配方生成器:"), "https://updatetls.com/zh/generator/")
		} else {
			fmt.Fprintf(&b, "  %s %s\n", dim("Config recipe generator:"), "https://updatetls.com/en/generator/")
		}
	}

	// 4. Artifacts path summary
	if outDir != "" {
		b.WriteString("\n")
		cleanOut := SanitizeTerm(outDir, 128)
		if zh {
			fmt.Fprintf(&b, "本地 0600 离线报告已写入: %s (%s)\n", bold(cleanOut), strings.Join(formats, ", "))
		} else {
			fmt.Fprintf(&b, "Local 0600 artifacts written to: %s (%s)\n", bold(cleanOut), strings.Join(formats, ", "))
		}
	}
	return b.String()
}

var (
	reStaticOpenSSLMLKEM = regexp.MustCompile(`^Static Embedded OpenSSL ([^ ]+) \(ML-KEM Capable · Activation Unknown\)$`)
	reStaticOpenSSLPre35 = regexp.MustCompile(`^Static Embedded OpenSSL ([^ ]+) \(< 3\.5 Native ML-KEM · Verify Live\)$`)
	reRuntimeOpenSSLPre  = regexp.MustCompile(`^Runtime Mapped openssl ([^ ]+) \(< 3\.5 Native ML-KEM · Verify Live\)$`)
	reClassicalAttempt   = regexp.MustCompile(`^Classical Negotiated \(This Attempt: (.+)\)$`)
	reClassicalStartTLS  = regexp.MustCompile(`^Classical Negotiated \((.+) via STARTTLS\)$`)
	reClassicalSimple    = regexp.MustCompile(`^Classical Negotiated \((.+)\)$`)
	reObservedLiveGroup  = regexp.MustCompile(`^Observed Live \((.+)\)$`)
	rePolicyDisablesPQC  = regexp.MustCompile(`^Policy Disables OpenSSL PQC \((.+)\)$`)
	rePkgSummary         = regexp.MustCompile(`^OS ([^ ]+) package database records ([^ ]+) version ([^ ]+)\. Installed package version does not guarantee running daemons were restarted or have PQC enabled\.$`)
	reGoBinMLKEMSummary  = regexp.MustCompile(`^Listening binary ([^ ]+) was compiled with ([^,]+), whose stdlib crypto/tls supports X25519MLKEM768 by default \(runtime activation unverified\)\.$`)
	reGoBinPre124Summary = regexp.MustCompile(`^Listening binary ([^ ]+) was compiled with ([^ ]+) \(stdlib predates Go 1\.24 native ML-KEM\); runtime TLS posture requires live probing\.$`)
	reELFStackSummary    = regexp.MustCompile(`^Listening process ([^ ]+) links/maps cryptographic stack metadata \((.+)\)\. Library capability does not prove runtime activation or system policy allowance\.$`)
	rePkgName            = regexp.MustCompile(`^Package (.+) \(([^)]+)\)$`)
	reGoSvcName          = regexp.MustCompile(`^Go Service \((.+)\)$`)
	reELFAttrName        = regexp.MustCompile(`^ELF Crypto Attribution \((.+)\)$`)
	rePEAttrName         = regexp.MustCompile(`^PE / Schannel Crypto Attribution \((.+)\)$`)
	reLiveEndpointName   = regexp.MustCompile(`^Live Endpoint (.+)$`)
	reTLSEndpointName    = regexp.MustCompile(`^TLS Endpoint (.+)$`)
	reSSHServerName      = regexp.MustCompile(`^SSH Server (.+)$`)
	reMySQLName          = regexp.MustCompile(`^MySQL/MariaDB (.+)$`)
	rePGName             = regexp.MustCompile(`^PostgreSQL (.+)$`)
	reSMTPName           = regexp.MustCompile(`^SMTP STARTTLS (.+)$`)
	reIMAPName           = regexp.MustCompile(`^IMAP STARTTLS (.+)$`)
	reUnlinkedLibName    = regexp.MustCompile(`^(.+) Unlinked libcrypto$`)
	reGoClientMethod     = regexp.MustCompile(`^Go ([0-9.]+) TLS 1\.3 Hybrid ML-KEM Client$`)
)

// LocalizePrivacyBoundary translates the report privacy boundary note for zh output while keeping JSON untouched.
func LocalizePrivacyBoundary(raw, redactionMode, lang string) string {
	if NormalizeLang(lang) != "zh" {
		return raw
	}
	switch redactionMode {
	case "strict":
		return "零遥测上传，严格脱敏共享模式（--redact-strict）。主机名、非回环 IP、SNI、证书主题、用户目录以及非标准自定义 systemd 服务名与进程名均已确定性匿名化。"
	case "full":
		return "零遥测上传，脱敏共享模式（--redact）。注意：操作系统版本、已安装软件版本与端口拓扑仍可能具备一定可识别性（如需匿名化自定义服务与进程名，可使用 --redact-strict）。"
	case "host":
		return "零遥测上传，仅脱敏主机名模式（--redact-host）。"
	default:
		if strings.Contains(raw, "Zero telemetry") {
			return "零遥测上传，纯本地离线检测（未启用脱敏；如需对外共享报告，建议加上 --redact 或 --redact-strict）。"
		}
		return raw
	}
}

// LocalizeCategory translates common finding categories for zh rendering.
func LocalizeCategory(cat, lang string) string {
	if NormalizeLang(lang) != "zh" {
		return cat
	}
	switch cat {
	case "Installed Package":
		return "已安装软件包"
	case "Listening Binary":
		return "监听进程二进制"
	case "Live Endpoint (TLS)":
		return "本地实测端口 (TLS)"
	case "Live Endpoint (SSH)":
		return "本地实测端口 (SSH)"
	case "Live Endpoint (PostgreSQL)":
		return "本地实测端口 (PostgreSQL)"
	case "Live Endpoint (MySQL)":
		return "本地实测端口 (MySQL)"
	case "Live Endpoint (SMTP)":
		return "本地实测端口 (SMTP)"
	case "Live Endpoint (IMAP)":
		return "本地实测端口 (IMAP)"
	case "Live Endpoint (Redis)":
		return "本地实测端口 (Redis)"
	case "System Crypto", "crypto_policy":
		return "系统密码库 / 加密策略"
	case "Kernel Crypto":
		return "内核密码模块"
	case "Static Config":
		return "静态配置文件"
	case "SSH":
		return "SSH 协议栈"
	case "Container":
		return "容器环境"
	default:
		return cat
	}
}

// LocalizeEvidenceKind translates canonical evidenceKind tokens for zh rendering.
func LocalizeEvidenceKind(kind, lang string) string {
	if NormalizeLang(lang) != "zh" {
		return kind
	}
	switch kind {
	case "negotiated":
		return "实测握手协商"
	case "advertised":
		return "协议明文通告"
	case "configured":
		return "静态配置解析"
	case "binary_capability":
		return "二进制能力探测"
	case "package_db":
		return "系统包数据库"
	case "unknown":
		return "未实测/待核验"
	default:
		return kind
	}
}

// LocalizeFindingName translates standard finding title prefixes for zh rendering.
func LocalizeFindingName(name, lang string) string {
	if NormalizeLang(lang) != "zh" {
		return name
	}
	switch name {
	case "System Crypto Policy":
		return "系统加密策略 (crypto-policies)"
	case "Windows Schannel / CNG TLS 1.3 & PQC Policy":
		return "Windows Schannel / CNG TLS 1.3 与后量子策略"
	case "System OpenSSL CLI":
		return "系统 OpenSSL 命令行"
	case "OpenSSH Client Binary":
		return "OpenSSH 客户端二进制"
	case "Linux /proc/crypto Registrations":
		return "Linux 内核 /proc/crypto 注册表"
	}
	if m := rePkgName.FindStringSubmatch(name); len(m) == 3 {
		return fmt.Sprintf("软件包 %s (%s)", m[1], m[2])
	}
	if m := reGoSvcName.FindStringSubmatch(name); len(m) == 2 {
		return fmt.Sprintf("Go 监听进程 (%s)", m[1])
	}
	if m := reELFAttrName.FindStringSubmatch(name); len(m) == 2 {
		return fmt.Sprintf("ELF 密码栈归因 (%s)", m[1])
	}
	if m := rePEAttrName.FindStringSubmatch(name); len(m) == 2 {
		return fmt.Sprintf("PE / Schannel 密码栈归因 (%s)", m[1])
	}
	if m := reLiveEndpointName.FindStringSubmatch(name); len(m) == 2 {
		return fmt.Sprintf("本地实测端口 %s", m[1])
	}
	if m := reTLSEndpointName.FindStringSubmatch(name); len(m) == 2 {
		return fmt.Sprintf("TLS 本地端口 %s", m[1])
	}
	if m := reSSHServerName.FindStringSubmatch(name); len(m) == 2 {
		return fmt.Sprintf("SSH 服务端口 %s", m[1])
	}
	if m := reMySQLName.FindStringSubmatch(name); len(m) == 2 {
		return fmt.Sprintf("MySQL/MariaDB 端口 %s", m[1])
	}
	if m := rePGName.FindStringSubmatch(name); len(m) == 2 {
		return fmt.Sprintf("PostgreSQL 端口 %s", m[1])
	}
	if m := reSMTPName.FindStringSubmatch(name); len(m) == 2 {
		return fmt.Sprintf("SMTP STARTTLS 端口 %s", m[1])
	}
	if m := reIMAPName.FindStringSubmatch(name); len(m) == 2 {
		return fmt.Sprintf("IMAP STARTTLS 端口 %s", m[1])
	}
	if m := reUnlinkedLibName.FindStringSubmatch(name); len(m) == 2 {
		return fmt.Sprintf("%s 映射已删除旧版 libcrypto", m[1])
	}
	return name
}

// LocalizeEvidenceLabel translates common evidenceLabel strings into clear Chinese.
func LocalizeEvidenceLabel(label, lang string) string {
	if NormalizeLang(lang) != "zh" {
		return label
	}
	if m := reStaticOpenSSLMLKEM.FindStringSubmatch(label); len(m) == 2 {
		return fmt.Sprintf("静态内置 OpenSSL %s（具备 ML-KEM 能力 · 运行时激活状态待核验）", m[1])
	}
	if m := reStaticOpenSSLPre35.FindStringSubmatch(label); len(m) == 2 {
		return fmt.Sprintf("静态内置 OpenSSL %s（低于 3.5，无原生 ML-KEM · 需实测确认）", m[1])
	}
	if m := reRuntimeOpenSSLPre.FindStringSubmatch(label); len(m) == 2 {
		return fmt.Sprintf("运行时映射 OpenSSL %s（低于 3.5，无原生 ML-KEM · 需实测确认）", m[1])
	}
	if m := reClassicalAttempt.FindStringSubmatch(label); len(m) == 2 {
		return fmt.Sprintf("实测仅协商传统算法（本次：%s）", m[1])
	}
	if m := reClassicalStartTLS.FindStringSubmatch(label); len(m) == 2 {
		return fmt.Sprintf("实测仅协商传统算法（STARTTLS：%s）", m[1])
	}
	if m := reClassicalSimple.FindStringSubmatch(label); len(m) == 2 {
		return fmt.Sprintf("实测仅协商传统算法（%s）", m[1])
	}
	if m := reObservedLiveGroup.FindStringSubmatch(label); len(m) == 2 {
		return fmt.Sprintf("已实测后量子协商（%s）", m[1])
	}
	if m := rePolicyDisablesPQC.FindStringSubmatch(label); len(m) == 2 {
		return fmt.Sprintf("系统策略禁用了 OpenSSL 后量子（%s）", m[1])
	}
	exact := map[string]string{
		"Classical Only (Go < 1.24 Lacks Stdlib ML-KEM)":                                       "仅传统加密（Go < 1.24 标准库不含 ML-KEM）",
		"No ML-KEM in Default Provider":                                                        "默认 Provider 不含 ML-KEM 算法",
		"Advertised Classical KEX (Unauthenticated)":                                           "仅通告传统 SSH 密钥交换（未认证明文）",
		"Runtime Mapped PQC-Capable Library (Activation Unknown)":                              "运行时已映射具备后量子能力的密码库（激活状态待核验）",
		"Mapped File Deleted on Disk (Restart Check)":                                          "内存映射的密码库文件已在磁盘删除（建议重启进程）",
		"Linked Crypto Library Observed (Verify Live)":                                         "已观测到链接密码库（需实测确认）",
		"Schannel PQC Curves Configured":                                                       "已配置 Schannel 后量子曲线",
		"Schannel ML-KEM Capable (Opt-In Curve Policy)":                                        "Schannel 具备 ML-KEM 能力（需显式开启曲线策略）",
		"Classical Only (Schannel Lacks ML-KEM)":                                               "仅传统加密（Schannel 不支持 ML-KEM）",
		"Schannel Policy Inspected (Verify Live)":                                              "已检查 Schannel 策略（建议实测确认）",
		"Advertised ML-KEM (Unauthenticated)":                                                  "已通告 ML-KEM（未认证明文通告）",
		"Caddy Static Config Parsed":                                                           "已解析 Caddy 静态配置",
		"PostgreSQL TLS Config Parsed":                                                         "已解析 PostgreSQL TLS 配置",
		"Capable (Caddy 2.10+ Built on Go 1.24+ Default X25519MLKEM768)":                        "具备能力（Caddy 2.10+ 基于 Go 1.24+，默认支持 X25519MLKEM768）",
		"Capable (GnuTLS 3.8.9+ ML-KEM & ML-DSA)":                                              "具备能力（GnuTLS 3.8.9+ 支持 ML-KEM 与 ML-DSA）",
		"Capable (JDK 25+ Native TLS ML-KEM & ML-DSA)":                                         "具备能力（JDK 25+ 原生 TLS 支持 ML-KEM 与 ML-DSA）",
		"Capable (NSS 3.107+ X25519MLKEM768)":                                                  "具备能力（NSS 3.107+ 支持 X25519MLKEM768）",
		"Capable (OpenSSH 10.0+ Default ML-KEM Preferred)":                                     "具备能力（OpenSSH 10.0+ 默认优先 ML-KEM）",
		"Capable (OpenSSL 3.5+ Native ML-KEM/ML-DSA)":                                          "具备能力（OpenSSL 3.5+ 原生支持 ML-KEM / ML-DSA）",
		"Client Capable (Probe sshd Live)":                                                     "客户端具备能力（建议对 sshd 端口实测）",
		"Conditional (Depends on Linked TLS Backend)":                                          "有条件支持（取决于实际链接的 TLS 后端库）",
		"Conditional (Inherits Linked OpenSSL 3.5+)":                                           "有条件支持（继承所链接的 OpenSSL 3.5+ 能力）",
		"Conditional (PG 18+ Supports Multi-Group ssl_groups; Requires OpenSSL 3.5+)":          "有条件支持（PG 18+ 支持多组 ssl_groups，需配合 OpenSSL 3.5+）",
		"Handshake Failed / Unknown":                                                           "握手失败 / 状态未知",
		"Kernel Crypto Observed (host_proc)":                                                   "已观测到内核密码模块 (host_proc)",
		"Legacy Node.js (< 24; Bundles OpenSSL 3.0)":                                           "旧版 Node.js（< 24，内置 OpenSSL 3.0）",
		"Library Capable (Verify Daemons)":                                                     "密码库具备能力（需核验业务进程是否已加载）",
		"Not Inspected (Least-Privilege Default)":                                              "未检测（最小权限默认跳过）",
		"Toolchain Capable (Go >= 1.24 · Activation Unknown)":                                  "工具链具备能力（Go >= 1.24 · 运行时激活状态待核验）",
		"Stdlib Predates Go 1.24 ML-KEM (Verify Live)":                                         "标准库早于 Go 1.24（不含原生 ML-KEM · 需实测）",
		"Bundled BoringSSL Detected (Version Unverified)":                                      "检测到内置 BoringSSL（版本待核验）",
	}
	if zh, ok := exact[label]; ok {
		return zh
	}
	return label
}

// LocalizeMethod translates standard probe method descriptions for zh rendering.
func LocalizeMethod(method, lang string) string {
	if NormalizeLang(lang) != "zh" {
		return method
	}
	if m := reGoClientMethod.FindStringSubmatch(method); len(m) == 2 {
		return fmt.Sprintf("Go %s TLS 1.3 混合 ML-KEM 客户端握手探测", m[1])
	}
	exact := map[string]string{
		"Read-only dpkg package database inspection":                                          "只读检查 dpkg 系统包数据库",
		"Read-only Windows Registry inspection (SCHANNEL & CNG SSL\\00010002)":                "只读检查 Windows 注册表（SCHANNEL 与 CNG SSL\\00010002）",
		"Windows PE import table / kernel HTTP.sys Schannel inspection":                       "Windows PE 导入表与内核 HTTP.sys Schannel 只读检查",
		"Read-only rpm package database inspection":                                           "只读检查 rpm 系统包数据库",
		"Read-only apk package database inspection":                                           "只读检查 apk 系统包数据库",
		"ELF DT_NEEDED, /proc/<pid>/maps embedded library version & .rodata marker inspection": "ELF DT_NEEDED、/proc/<pid>/maps 映射库版本与 .rodata 特征只读检查",
		"Go debug/buildinfo on /proc/<pid>/exe":                                               "读取 /proc/<pid>/exe 的 Go debug/buildinfo 构建元数据",
		"RFC 4253 SSH_MSG_KEXINIT wire probe":                                                 "RFC 4253 SSH_MSG_KEXINIT 协议报文实测",
		"Skipped (no docker.sock access)":                                                     "已跳过（未访问 docker.sock，遵循最小权限原则）",
		"openssl list -kem-algorithms":                                                        "openssl list -kem-algorithms（查询本机 OpenSSL KEM 算法）",
		"os.OpenRoot PostgreSQL last-wins + auto.conf parser":                                 "受限只读解析 PostgreSQL 配置（含 auto.conf 覆盖规则）",
		"os.OpenRoot bounded daemon config parser":                                            "受限只读解析服务静态配置文件",
		"os.OpenRoot bounded read of /proc/crypto (selftest=passed, internal=no)":             "受限只读检查 /proc/crypto 内核密码表（selftest=passed）",
		"ssh -Q kex":                                                                          "ssh -Q kex（查询本机 SSH 客户端支持的密钥交换算法）",
	}
	if zh, ok := exact[method]; ok {
		return zh
	}
	return method
}

// LocalizeSummary translates common finding summary templates into Chinese while preserving technical tokens.
func LocalizeSummary(summary, lang string) string {
	if NormalizeLang(lang) != "zh" {
		return summary
	}
	if m := rePkgSummary.FindStringSubmatch(summary); len(m) == 4 {
		return fmt.Sprintf("系统 %s 包数据库记录 %s 版本为 %s。磁盘安装包版本并不等同于运行中进程已重启或已激活后量子加密。", m[1], m[2], m[3])
	}
	if m := reGoBinMLKEMSummary.FindStringSubmatch(summary); len(m) == 3 {
		return fmt.Sprintf("监听进程 %s 使用 %s 编译，其标准库 crypto/tls 默认支持 X25519MLKEM768（实际运行态激活情况仍需端口实测）。", m[1], m[2])
	}
	if m := reGoBinPre124Summary.FindStringSubmatch(summary); len(m) == 3 {
		return fmt.Sprintf("监听进程 %s 使用 %s 编译（标准库早于 Go 1.24 原生 ML-KEM），实际 TLS 协商状态需执行本地端口实测。", m[1], m[2])
	}
	if m := reELFStackSummary.FindStringSubmatch(summary); len(m) == 3 {
		return fmt.Sprintf("监听进程 %s 链接/映射了底层密码栈元数据（%s）。仅凭密码库能力无法证明运行时已激活或系统策略已放行。", m[1], m[2])
	}
	return summary
}

// LocalizeLimitations translates common probe limitations notes into Chinese.
func LocalizeLimitations(lim, lang string) string {
	if NormalizeLang(lang) != "zh" {
		return lim
	}
	exact := map[string]string{
		"A failed handshake does not prove absence of PQC support; check reachability, SNI, ALPN, or mTLS policy.":                                                                                                "握手失败并不代表服务不支持后量子加密；请检查端口连通性、SNI、ALPN 或 mTLS 双向认证策略。",
		"CLI provider availability does not prove running daemons link this library or negotiate ML-KEM.":                                                                                                          "命令行工具存在可用 Provider，不代表正在运行的后台服务已链接该库或已协商 ML-KEM。",
		"Command-line flags or pending reloads may differ from on-disk config. Verify live via `--target postgres://127.0.0.1:5432?mode=auto`.":                                                                    "启动参数或未重载的配置可能与磁盘文件不一致，建议通过 `--target postgres://127.0.0.1:5432?mode=auto` 实测确认。",
		"Containers in separate mount/network namespaces may ship older OpenSSL 3.0 libraries even when the host runs OpenSSL 3.5+.":                                                                               "处于独立挂载/网络命名空间的容器仍可能内置旧版 OpenSSL 3.0，即使宿主机已升级至 OpenSSL 3.5+。",
		"ELF and mapped library versions cannot prove whether ML-KEM is enabled in service config or permitted by system crypto-policies.":                                                                         "ELF 与内存映射库版本仅反映底层能力，无法证明业务配置已开启 ML-KEM 或系统 crypto-policies 已允许使用。",
		"Embedded Go buildinfo proves compiler toolchain version only — NOT that the app serves TLS, uses stdlib crypto/tls, or has not disabled ML-KEM.":                                                          "内嵌 Go buildinfo 仅证明编译工具链版本，无法证明进程对外提供 TLS、使用标准库 crypto/tls 或未手动禁用 ML-KEM。",
		"Kernel /proc/crypto shows registered kernel implementations (which in containers reflect the shared host kernel unless masked), not whether userspace TLS services invoke them or hold FIPS 140-3 validation.": "内核 /proc/crypto 仅反映内核已注册算法（容器内通常共享宿主机内核视图），不代表用户态 TLS 服务已调用或已通过 FIPS 140-3 认证。",
		"Package database reflects installed files on disk; running services may still map older libraries or restrict curves via config/crypto-policies.":                                                         "系统包数据库仅反映磁盘已安装文件；运行中服务可能仍在使用重启前的旧库，或被配置文件/系统加密策略限制了曲线。",
		"SSH_MSG_KEXINIT is an unauthenticated cleartext advertisement; actual negotiated KEX also depends on each SSH client's preference order.":                                                                 "SSH_MSG_KEXINIT 属于未认证明文通告；实际协商结果同时取决于客户端的算法优先级顺序。",
		"Static config files may differ from loaded worker state and unexpanded includes are not evaluated; verify live negotiation via --target.":                                                                 "静态配置文件可能与已加载的进程状态存在差异，且未展开的 include 文件未纳入评估；请通过 --target 实测确认。",
		"ssh -Q inspects the client binary only, NOT sshd runtime configuration.":                                                                                                                                  "ssh -Q 仅检查本机 SSH 客户端二进制能力，不代表 sshd 服务端的运行时配置。",
	}
	if zh, ok := exact[lim]; ok {
		return zh
	}
	return lim
}

// LocalizeRemediation translates common next-step remediation hints into Chinese.
func LocalizeRemediation(rem, lang string) string {
	if NormalizeLang(lang) != "zh" {
		return rem
	}
	exact := map[string]string{
		"Check whether this listener links OpenSSL < 3.5 or pins legacy ssl_ecdh_curve / TLS 1.2.":                                                                                                                                                              "请检查该监听服务是否链接了 OpenSSL < 3.5，或在配置中锁死了传统 ssl_ecdh_curve / TLS 1.2。",
		"Upgrade OS to OpenSSL 3.5+ or front TLS with a Go 1.24+/1.27 terminator.":                                                                                                                                                                              "建议将系统升级至 OpenSSL 3.5+，或在服务前部署 Go 1.24+/1.27（如 Caddy）或 OpenSSL 3.5 反向代理终结后量子 TLS。",
		"Upgrade MySQL/MariaDB host OpenSSL to 3.5+ and ensure TLS 1.3 is enabled.":                                                                                                                                                                             "请将 MySQL/MariaDB 宿主机 OpenSSL 升级至 3.5+ 并确保启用 TLS 1.3。",
		"Upgrade host OpenSSL to 3.5+ (and configure ssl_groups on PostgreSQL 18+) or front with a PQC TLS proxy.":                                                                                                                                              "请将宿主机 OpenSSL 升级至 3.5+（并在 PostgreSQL 18+ 中配置 ssl_groups），或前置后量子 TLS 代理。",
		"Upgrade to OpenSSH 9.9+/10.x or remove classical KexAlgorithms pinning in sshd_config.":                                                                                                                                                                "请升级至 OpenSSH 9.9+/10.x，或移除 sshd_config 中显式锁定的传统 KexAlgorithms 配置。",
		"Upgrade SMTP mail server OpenSSL to 3.5+ and enable TLS 1.3 hybrid ML-KEM groups.":                                                                                                                                                                     "请将 SMTP 邮件服务器 OpenSSL 升级至 3.5+ 并启用 TLS 1.3 混合 ML-KEM 密钥交换组。",
		"Upgrade IMAP mail server OpenSSL to 3.5+ and enable TLS 1.3 hybrid ML-KEM groups.":                                                                                                                                                                     "请将 IMAP 邮件服务器 OpenSSL 升级至 3.5+ 并启用 TLS 1.3 混合 ML-KEM 密钥交换组。",
		"Audit container base images in CI (e.g., migrate Debian bookworm to trixie) or probe exposed container loopback ports explicitly via --target.":                                                                                                      "建议在 CI 中审计容器基础镜像（例如将 Debian bookworm 升级至 trixie），或使用 --target 对容器暴露的本地回环端口进行实测。",
		"Confirm live negotiation against the listening address using --target.":                                                                                                                                                                               "请使用 --target 对该监听地址发起本地握手实测，确认实际协商算法。",
		"Cross-check running daemons and verify live negotiation with `updatetls probe --target`.":                                                                                                                                                             "请核对正在运行的后台服务，并使用 `updatetls probe --target` 实测确认实际握手协商结果。",
		"On PostgreSQL 18+ with OpenSSL 3.5+, set ssl_groups = 'X25519MLKEM768:X25519'; PostgreSQL 17 and earlier pin ssl_ecdh_curve via OBJ_sn2nid (classical P-256) and require upgrading to PG 18+ or terminating TLS in front of PG.":                      "在 PostgreSQL 18+ 搭配 OpenSSL 3.5+ 时可设置 ssl_groups = 'X25519MLKEM768:X25519'；PG 17 及更早版本受限于单曲线 ssl_ecdh_curve，建议升级至 PG 18+ 或在前置反向代理层终结后量子 TLS。",
		"Remove explicit classical-only `curves` blocks in Caddyfile so Go 1.24+ stdlib prefers X25519MLKEM768 automatically, then verify live via --target.":                                                                                                  "移除 Caddyfile 中显式限制为传统曲线的 `curves` 配置块，让 Go 1.24+ 标准库自动优先协商 X25519MLKEM768，随后通过 --target 实测验证。",
		"Run `--target ssh://127.0.0.1:22` to inspect live sshd KEXINIT advertisement.":                                                                                                                                                                        "运行 `--target ssh://127.0.0.1:22` 实测 sshd 服务端的实时 KEXINIT 密钥交换通告。",
		"Use this as symmetric/hash context alongside live --target TLS handshakes and library checks.":                                                                                                                                                        "可将此结果作为对称加密/哈希背景参考，并结合 --target 实测 TLS 握手与密码库检查综合评估。",
		"Verify actual listening port handshake with `updatetls probe --target`.":                                                                                                                                                                              "请使用 `updatetls probe --target` 实测监听端口的实际握手结果。",
		"Verify actual running listeners using --target.":                                                                                                                                                                                                      "请使用 --target 实测实际运行中的监听端口。",
		"Verify client fleets also run OpenSSH 9.9+/10.x to negotiate mlkem768x25519-sha256.":                                                                                                                                                                  "请确认运维客户端同样升级至 OpenSSH 9.9+/10.x，以便双方协商 mlkem768x25519-sha256。",
		"Verify listener address, SNI (?sni=...), and firewall/mTLS settings before re-probing.":                                                                                                                                                               "请检查监听地址、SNI 参数（?sni=...）以及本地防火墙或 mTLS 配置后重试探测。",
	}
	if zh, ok := exact[rem]; ok {
		return zh
	}
	if strings.HasPrefix(rem, "On RHEL/Rocky/AlmaLinux 9 with OpenSSL 3.5+, test enabling the PQ subpolicy") {
		return "在搭载 OpenSSL 3.5+ 的 RHEL/Rocky/AlmaLinux 9 上，可测试启用后量子子策略（`update-crypto-policies --set DEFAULT:PQ`）或在各服务中显式配置 ML-KEM 曲线组，随后重新实测验证。"
	}
	return rem
}
