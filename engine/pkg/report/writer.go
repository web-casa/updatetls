package report

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// WriteOptions controls local artifact output security, CBOM spec version, selected formats, language, and overwrite behavior.
type WriteOptions struct {
	OutDir    string
	Overwrite bool
	CBOMSpec  string   // "1.7" (default) | "1.6"
	Formats   []string // Optional subset of artifact formats/filenames (empty or "all" writes all 5 artifacts)
	Lang      string   // "en" (default) | "zh" for human-facing offline report.html
}

var artifactFilenames = []string{
	"report.json",
	"cbom.cyclonedx.json",
	"report.sarif.json",
	"report.md",
	"report.html",
}

// ParseArtifactFormats normalizes a comma-separated --format string (e.g. "all", "html,cdx", "json,html,cdx")
// into the canonical ordered slice of artifact filenames to write. Unknown tokens always fail closed.
func ParseArtifactFormats(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "all") {
		return append([]string{}, artifactFilenames...), nil
	}
	want := make(map[string]bool, len(artifactFilenames))
	sawAll := false
	for _, part := range strings.Split(trimmed, ",") {
		tok := strings.ToLower(strings.TrimSpace(part))
		if tok == "" {
			continue
		}
		switch tok {
		case "all":
			sawAll = true
		case "json", "report.json":
			want["report.json"] = true
		case "cdx", "cbom", "cyclonedx", "cbom.cyclonedx.json":
			want["cbom.cyclonedx.json"] = true
		case "sarif", "report.sarif.json":
			want["report.sarif.json"] = true
		case "md", "markdown", "report.md":
			want["report.md"] = true
		case "html", "report.html":
			want["report.html"] = true
		default:
			return nil, fmt.Errorf("unknown --format token %q (allowed: all, json, html, md, cdx, sarif)", part)
		}
	}
	if sawAll {
		return append([]string{}, artifactFilenames...), nil
	}
	if len(want) == 0 {
		return nil, errors.New("--format cannot be empty (allowed: all, json, html, md, cdx, sarif)")
	}
	out := make([]string, 0, len(want))
	for _, canonical := range artifactFilenames {
		if want[canonical] {
			out = append(out, canonical)
		}
	}
	return out, nil
}

func resolveSelectedArtifacts(formats []string) ([]string, error) {
	if len(formats) == 0 {
		return append([]string{}, artifactFilenames...), nil
	}
	return ParseArtifactFormats(strings.Join(formats, ","))
}

// WriteOfflineArtifacts writes report.json, cbom.cyclonedx.json, report.md, and zero-external-link report.html
// using Go 1.24+/1.27 os.OpenRoot for traversal/symlink-resistant directory-confined atomic writes.
// Existing directories are never silently chmodded; existing files are NOT overwritten unless Overwrite=true.
func WriteOfflineArtifacts(r *HostAuditReport, opts WriteOptions) error {
	if r == nil {
		return errors.New("nil audit report")
	}
	outDir := filepath.Clean(opts.OutDir)
	if outDir == "" || outDir == "." || outDir == "/" || outDir == ".." {
		return fmt.Errorf("refusing to write artifacts directly into unsafe directory %q", opts.OutDir)
	}
	if absOut, absErr := filepath.Abs(outDir); absErr == nil && filepath.Dir(absOut) == absOut {
		return fmt.Errorf("refusing to write artifacts directly into filesystem root %q", opts.OutDir)
	}

	// 1. Validate or create output directory without silently chmodding existing user directories.
	info, err := os.Lstat(outDir)
	if err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("failed checking output directory %s: %w", outDir, err)
		}
		if mkErr := os.MkdirAll(outDir, 0o700); mkErr != nil {
			return fmt.Errorf("failed creating output directory %s: %w", outDir, mkErr)
		}
	} else {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write to symlink output directory %s", outDir)
		}
		if !info.IsDir() {
			return fmt.Errorf("output path %s exists and is not a directory", outDir)
		}
		if err := checkDirOwnership(info, outDir); err != nil {
			return err
		}
	}

	selectedNames, err := resolveSelectedArtifacts(opts.Formats)
	if err != nil {
		return err
	}

	// 2. Open held os.Root handle so every subsequent file op stays strictly confined inside outDir.
	root, err := os.OpenRoot(outDir)
	if err != nil {
		return fmt.Errorf("failed opening confined output root %s: %w", outDir, err)
	}
	defer root.Close()

	// 2b. Acquire confined directory-level O_EXCL write lock to prevent concurrent runs from clobbering without --overwrite (Pi P2-1).
	const writeLockName = ".updatetls.write.lock"
	lockFile, lockErr := root.OpenFile(writeLockName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if lockErr != nil {
		return fmt.Errorf("another updatetls write is in progress in %s (if stale after a crash, remove %s): %w", outDir, filepath.Join(outDir, writeLockName), lockErr)
	}
	_ = lockFile.Close()
	defer func() { _ = root.Remove(writeLockName) }()

	// 3. Enforce no-overwrite-by-default under lock before touching disk.
	if !opts.Overwrite {
		for _, name := range selectedNames {
			if _, statErr := root.Lstat(name); statErr == nil {
				return fmt.Errorf("artifact %s already exists in %s (pass --overwrite to replace existing files)", name, outDir)
			}
		}
	}

	// 4. Render requested payloads in memory first so partial failures never leave half-written sets.
	need := make(map[string]bool, len(selectedNames))
	for _, n := range selectedNames {
		need[n] = true
	}
	files := make(map[string][]byte, len(selectedNames))
	if need["report.json"] {
		jsonBytes, jErr := json.MarshalIndent(r, "", "  ")
		if jErr != nil {
			return jErr
		}
		files["report.json"] = jsonBytes
	}
	if need["cbom.cyclonedx.json"] {
		cbomSpec := opts.CBOMSpec
		if cbomSpec == "" {
			cbomSpec = "1.7"
		}
		cbomObj, cErr := BuildCycloneDXCBOM(r, cbomSpec)
		if cErr != nil {
			return cErr
		}
		cbomBytes, cErr := json.MarshalIndent(cbomObj, "", "  ")
		if cErr != nil {
			return cErr
		}
		files["cbom.cyclonedx.json"] = cbomBytes
	}
	if need["report.sarif.json"] {
		sarifObj := BuildSARIF210(r)
		sarifBytes, sErr := json.MarshalIndent(sarifObj, "", "  ")
		if sErr != nil {
			return sErr
		}
		files["report.sarif.json"] = sarifBytes
	}
	if need["report.md"] {
		files["report.md"] = []byte(RenderMarkdown(r))
	}
	if need["report.html"] {
		files["report.html"] = []byte(RenderSelfContainedHTMLWithLang(r, opts.Lang))
	}

	// 5. Two-phase atomic commit: stage & fsync ALL temp files first, then rename all, then fsync parent dir (Pi P2-1 & P2-2).
	staged := make(map[string]string, len(selectedNames))
	cleanupStaged := func() {
		for _, tmp := range staged {
			_ = root.Remove(tmp)
		}
	}

	for _, name := range selectedNames {
		data, ok := files[name]
		if !ok {
			cleanupStaged()
			return fmt.Errorf("internal error: missing rendered payload for artifact %s", name)
		}
		tmpName, err := stageTempInRoot(root, name, data, opts.Overwrite)
		if err != nil {
			cleanupStaged()
			return err
		}
		staged[name] = tmpName
	}

	for _, name := range selectedNames {
		tmpName := staged[name]
		if err := root.Rename(tmpName, name); err != nil {
			cleanupStaged()
			return fmt.Errorf("failed atomic rename %s -> %s: %w", tmpName, name, err)
		}
		delete(staged, name)
	}

	// Best-effort parent directory fsync for crash durability of rename metadata.
	if dirF, err := os.Open(outDir); err == nil {
		_ = dirF.Sync()
		_ = dirF.Close()
	}
	return nil
}

func stageTempInRoot(root *os.Root, finalName string, data []byte, overwrite bool) (string, error) {
	// Reject existing symlink or non-regular destination inside root even when --overwrite is set
	if st, err := root.Lstat(finalName); err == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
			return "", fmt.Errorf("refusing to overwrite non-regular or symlink destination %s", finalName)
		}
		if !overwrite {
			return "", fmt.Errorf("destination file %s already exists", finalName)
		}
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", fmt.Errorf("failed generating temp file token: %w", err)
	}
	tmpName := fmt.Sprintf(".%s.%s.tmp", finalName, hex.EncodeToString(rnd[:]))

	f, err := root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", fmt.Errorf("failed creating temp artifact %s: %w", tmpName, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = root.Remove(tmpName)
		return "", fmt.Errorf("failed writing %s: %w", tmpName, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = root.Remove(tmpName)
		return "", fmt.Errorf("failed fsync %s: %w", tmpName, err)
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpName)
		return "", fmt.Errorf("failed closing %s: %w", tmpName, err)
	}
	return tmpName, nil
}

// RenderMarkdown produces a clean, scannable Markdown report.
func RenderMarkdown(r *HostAuditReport) string {
	var md strings.Builder
	fmt.Fprintf(&md, "# UpdateTLS Offline Host Observation — `%s`\n\n", escMD(r.Hostname))
	fmt.Fprintf(&md, "- **Schema:** `%s` (`%s`, redaction: `%s`)\n", escMD(r.Schema), escMD(r.ProbeVersion), escMD(r.RedactionMode))
	if r.EvaluatedPolicy != "" {
		fmt.Fprintf(&md, "- **Evaluated Policy:** `%s`\n", escMD(r.EvaluatedPolicy))
	}
	fmt.Fprintf(&md, "- **OS:** %s (`%s` / %s)\n", escMD(r.OS), escMD(r.Kernel), escMD(r.Arch))
	fmt.Fprintf(&md, "- **Scanned At (UTC):** `%s`\n", escMD(r.ScannedAt))
	fmt.Fprintf(&md, "- **Coverage:** %d Observed Live · %d Configured · %d Capable · %d Classical Negotiated · %d Unknown (Total %d)\n",
		r.Coverage.ObservedLive, r.Coverage.Configured, r.Coverage.Capable, r.Coverage.ClassicalOnly, r.Coverage.Unknown, r.Coverage.TotalItems)
	fmt.Fprintf(&md, "- **Privacy Boundary:** %s\n", escMD(r.PrivacyBoundary))
	if r.NamespaceNote != "" {
		fmt.Fprintf(&md, "- **Namespace Scope:** %s\n", escMD(r.NamespaceNote))
	}
	md.WriteString("\n| ID | Component | Category | Kind | Result | Method | Summary |\n|---|---|---|---|---|---|---|\n")
	for _, f := range r.Findings {
		fmt.Fprintf(&md, "| `%s` | **%s** | %s | `%s` | `%s` | `%s` | %s |\n",
			escMD(f.ID), escMD(f.Name), escMD(f.Category), escMD(f.EvidenceKind), escMD(f.EvidenceLabel), escMD(f.Method), escMD(f.Summary))
	}
	if r.MiPing != nil {
		fmt.Fprintf(&md, "\n## GB/T 39786 & GM/T 0115 MiPing Technical Self-Check (%s)\n\n", escMD(r.MiPing.Standard))
		fmt.Fprintf(&md, "> %s\n\n", escMD(r.MiPing.Disclaimer))
		md.WriteString("| Control | Layer | Status | Evidence IDs | Summary |\n|---|---|---|---|---|\n")
		for _, c := range r.MiPing.Controls {
			evIDs := "-"
			if len(c.EvidenceIDs) > 0 {
				escaped := make([]string, len(c.EvidenceIDs))
				for i, id := range c.EvidenceIDs {
					escaped[i] = "`" + escMD(id) + "`"
				}
				evIDs = strings.Join(escaped, ", ")
			}
			fmt.Fprintf(&md, "| `%s` %s | %s | `%s` | %s | %s |\n",
				escMD(c.ControlID), escMD(c.Title), escMD(c.Layer), escMD(c.Status), evIDs, escMD(c.Summary))
		}
	}
	if r.Xinchuang != nil {
		md.WriteString("\n## Xinchuang Host & Hardware Metadata (Read-Only)\n\n")
		if r.Xinchuang.CPUVendor != "" || r.Xinchuang.CPUModel != "" {
			fmt.Fprintf(&md, "- **CPU Candidate:** %s (%s)\n", escMD(r.Xinchuang.CPUVendor), escMD(r.Xinchuang.CPUModel))
		}
		if r.Xinchuang.GMKernelStatus != "" {
			fmt.Fprintf(&md, "- **Kernel GM/T Crypto (`/proc/crypto`):** `%s` (SM3=%d, SM4=%d, SM2=%d, ZUC=%d)\n",
				escMD(r.Xinchuang.GMKernelStatus), len(r.Xinchuang.SM3Drivers), len(r.Xinchuang.SM4Drivers), len(r.Xinchuang.SM2Drivers), len(r.Xinchuang.ZUCDrivers))
		}
		if len(r.Xinchuang.PKCS11Modules) > 0 {
			fmt.Fprintf(&md, "- **PKCS#11 Modules (read-only):** `%s`\n", escMD(strings.Join(r.Xinchuang.PKCS11Modules, ", ")))
		}
		if len(r.Xinchuang.SDFMiddleware) > 0 {
			fmt.Fprintf(&md, "- **SDF/SKF Middleware Presence:** `%s`\n", escMD(strings.Join(r.Xinchuang.SDFMiddleware, ", ")))
		}
		if len(r.Xinchuang.PCIAccelerators) > 0 {
			fmt.Fprintf(&md, "- **PCIe Crypto Accelerators (read-only):** `%s`\n", escMD(strings.Join(r.Xinchuang.PCIAccelerators, ", ")))
		}
	}
	if len(r.Warnings) > 0 {
		md.WriteString("\n## Warnings & Incomplete Observations\n\n")
		for _, w := range r.Warnings {
			fmt.Fprintf(&md, "- %s\n", escMD(w))
		}
	}
	return md.String()
}

func escMD(s string) string {
	return strings.NewReplacer(
		"\\", "\\\\",
		"`", "'",
		"|", "\\|",
		"[", "\\[",
		"]", "\\]",
		"<", "&lt;",
		">", "&gt;",
		"\n", " ",
		"\r", "",
	).Replace(s)
}

// RenderSelfContainedHTML produces a zero-external-resource English HTML report with built-in @media print PDF layout.
func RenderSelfContainedHTML(r *HostAuditReport) string {
	return RenderSelfContainedHTMLWithLang(r, "en")
}

// RenderSelfContainedHTMLWithLang produces a zero-external-resource localized ("en" | "zh") HTML report
// with risk-priority sorting (without mutating r.Findings), a 3-tone executive banner, clickable KPI filters,
// strict CSP, and @media print PDF layout.
func RenderSelfContainedHTMLWithLang(r *HostAuditReport, lang string) string {
	normLang := NormalizeLang(lang)
	zh := normLang == "zh"

	// Localized UI strings
	type uiText struct {
		htmlLang      string
		titlePrefix   string
		heroEyebrow   string
		redactionLbl  string
		kernelLbl     string
		verdictRed    string
		verdictAmber  string
		verdictGreen  string
		kpiAll        string
		kpiClassical  string
		kpiUnknown    string
		kpiLive       string
		kpiConfigured string
		kpiCapable    string
		filterHint    string
		emptyFilter   string
		methodLbl     string
		evidenceLbl   string
		limitsLbl     string
		nextStepLbl   string
		evidenceIDs   string
		mipingTitle   string
		warnTitle     string
		homeURL       string
		homeLbl       string
		auditURL      string
		auditLbl      string
		genURL        string
		genLbl        string
		githubLbl     string
		footerNote    string
	}
	t := uiText{
		htmlLang:      "en",
		titlePrefix:   "UpdateTLS Offline Report",
		heroEyebrow:   "UPDATETLS OFFLINE REPORT · ZERO TELEMETRY",
		redactionLbl:  "REDACTION",
		kernelLbl:     "kernel",
		verdictRed:    "Priority Action Required — Classical-only or non-compliant TLS configuration detected",
		verdictAmber:  "Verification Recommended — No classical downgrade observed, but some components need live checks",
		verdictGreen:  "PQC Ready — All discovered components are capable, configured, or verified live",
		kpiAll:        "All Items",
		kpiClassical:  "Classical Only",
		kpiUnknown:    "Needs Review",
		kpiLive:       "Observed Live",
		kpiConfigured: "Configured",
		kpiCapable:    "Capable",
		filterHint:    "Click any summary card above to filter findings (sorted highest risk first).",
		emptyFilter:   "No findings match the selected filter.",
		methodLbl:     "Method",
		evidenceLbl:   "Evidence",
		limitsLbl:     "Limitations",
		nextStepLbl:   "Next step",
		evidenceIDs:   "Evidence IDs",
		mipingTitle:   "MiPing Technical Self-Check Mapping (Non-Official)",
		warnTitle:     "Warnings & Scope Limits",
		homeURL:       "https://updatetls.com/en/",
		homeLbl:       "UpdateTLS Home",
		auditURL:      "https://updatetls.com/en/audit/",
		auditLbl:      "Browser Audit Workbench",
		genURL:        "https://updatetls.com/en/generator/",
		genLbl:        "Config Recipe Generator",
		githubLbl:     "GitHub Repository",
		footerNote:    "Generated locally by UpdateTLS Offline Probe · Zero automatic network requests or telemetry",
	}
	if zh {
		t = uiText{
			htmlLang:      "zh-CN",
			titlePrefix:   "UpdateTLS 离线主机检测报告",
			heroEyebrow:   "UPDATETLS 离线主机报告 · 零遥测上传",
			redactionLbl:  "脱敏模式",
			kernelLbl:     "内核",
			verdictRed:    "发现需优先升级项 — 检测到仅传统加密或策略不合规配置，建议优先升级至后量子混合密钥交换",
			verdictAmber:  "存在待核验项 — 未发现明确传统加密降级，建议对未实测端口执行本地 --target 核验",
			verdictGreen:  "后量子就绪 — 已探测组件均具备后量子能力或已实测启用后量子加密",
			kpiAll:        "全部项目",
			kpiClassical:  "仅传统加密",
			kpiUnknown:    "待核验",
			kpiLive:       "已实测后量子",
			kpiConfigured: "已配置",
			kpiCapable:    "具备能力",
			filterHint:    "点击上方统计卡片可快速筛选对应状态（默认按风险从高到低排序）。",
			emptyFilter:   "当前筛选条件下暂无检测项。",
			methodLbl:     "检测方法",
			evidenceLbl:   "实测证据",
			limitsLbl:     "观测边界",
			nextStepLbl:   "下一步建议",
			evidenceIDs:   "关联证据 ID",
			mipingTitle:   "密评辅助自查映射（非正式测评报告）",
			warnTitle:     "告警与观测边界说明",
			homeURL:       "https://updatetls.com/zh/",
			homeLbl:       "返回 UpdateTLS 官网",
			auditURL:      "https://updatetls.com/zh/audit/",
			auditLbl:      "打开本地审计工作台",
			genURL:        "https://updatetls.com/zh/generator/",
			genLbl:        "PQC 配置配方生成器",
			githubLbl:     "GitHub 开源仓库",
			footerNote:    "本报告由 UpdateTLS 离线探针在本地生成 · 打开本页不产生任何自动联网请求或遥测上报",
		}
	}

	// Sort a shallow copy by shared SARIF-aligned severity rank; never mutate r.Findings.
	view := append([]AuditFinding(nil), r.Findings...)
	sort.SliceStable(view, func(i, j int) bool {
		return FindingSeverityRank(view[i]) < FindingSeverityRank(view[j])
	})

	tone := ReportTone(r)
	verdictMsg := t.verdictGreen
	verdictTag := "[OK]"
	switch tone {
	case "red":
		verdictMsg = t.verdictRed
		verdictTag = "[!]"
	case "amber":
		verdictMsg = t.verdictAmber
		verdictTag = "[?]"
	}

	highRiskCount := 0
	var rows strings.Builder
	for _, f := range view {
		canonState := CanonicalEvidenceState(f.EvidenceState)
		cardTone := canonState
		pillClass := canonState
		riskAttr := "normal"
		isNonCompliant := f.EvidenceModel != nil && f.EvidenceModel.PolicyResult == "non_compliant"
		if IsHighRiskFinding(f) {
			riskAttr = "high"
			highRiskCount++
		}
		pillLabel := StatePrintTag(canonState) + " " + StateDisplayLabel(canonState, normLang)
		if isNonCompliant {
			cardTone = "classical_only"
			pillClass = "classical_only"
			if zh {
				pillLabel = "[!] 策略不合规 (" + StateDisplayLabel(canonState, normLang) + ")"
			} else {
				pillLabel = "[!] Policy Non-Compliant (" + StateDisplayLabel(canonState, normLang) + ")"
			}
		} else if f.EvidenceModel != nil && f.EvidenceModel.PolicyResult == "compliant" && r.EvaluatedPolicy != "" {
			if zh {
				pillLabel += " · 合规"
			} else {
				pillLabel += " · Compliant"
			}
		}
		evLabelLine := ""
		if strings.TrimSpace(f.EvidenceLabel) != "" {
			evLabelLine = fmt.Sprintf(`<div class="sublabel">%s</div>`, html.EscapeString(LocalizeEvidenceLabel(f.EvidenceLabel, normLang)))
		}
		fmt.Fprintf(&rows,
			`<div class="card finding-card tone-%s" id="finding-%s" data-state="%s" data-risk="%s"><div class="head"><div class="head-main"><span class="cat">%s · %s · %s</span><h3>%s</h3><div class="mono">%s</div>%s</div><span class="pill %s">%s</span></div><p>%s</p><div class="meta"><strong>%s:</strong> <code>%s</code> (%s)<br/><strong>%s:</strong> <code>%s</code><br/><strong>%s:</strong> %s<br/><strong>%s:</strong> %s</div></div>`,
			cardTone,
			html.EscapeString(f.ID), canonState, riskAttr,
			html.EscapeString(f.ID), html.EscapeString(LocalizeCategory(f.Category, normLang)), html.EscapeString(LocalizeEvidenceKind(f.EvidenceKind, normLang)),
			html.EscapeString(LocalizeFindingName(f.Name, normLang)), html.EscapeString(f.Version), evLabelLine,
			pillClass, html.EscapeString(pillLabel),
			html.EscapeString(LocalizeSummary(f.Summary, normLang)),
			html.EscapeString(t.methodLbl), html.EscapeString(LocalizeMethod(f.Method, normLang)), html.EscapeString(f.Source),
			html.EscapeString(t.evidenceLbl), html.EscapeString(f.EvidenceDetail),
			html.EscapeString(t.limitsLbl), html.EscapeString(LocalizeLimitations(f.Limitations, normLang)),
			html.EscapeString(t.nextStepLbl), html.EscapeString(LocalizeRemediation(f.Remediation, normLang)),
		)
	}
	if r.MiPing != nil {
		disclaimer := r.MiPing.Disclaimer
		if !zh && r.MiPing.DisclaimerEn != "" {
			disclaimer = r.MiPing.DisclaimerEn
		}
		fmt.Fprintf(&rows, `<div class="card"><div class="cat">GB/T 39786-2021 &amp; GM/T 0115-2021 · MIPING TECHNICAL SELF-CHECK</div><h3>%s</h3>`, html.EscapeString(t.mipingTitle))
		fmt.Fprintf(&rows, `<p class="meta">%s</p>`, html.EscapeString(disclaimer))
		for _, c := range r.MiPing.Controls {
			title := c.Title
			if !zh && c.TitleEn != "" {
				title = c.TitleEn
			}
			evNote := ""
			if len(c.EvidenceIDs) > 0 {
				evNote = fmt.Sprintf("<br/><strong>%s:</strong> <code>%s</code>", html.EscapeString(t.evidenceIDs), html.EscapeString(strings.Join(c.EvidenceIDs, ", ")))
			}
			fmt.Fprintf(&rows, `<div class="meta" style="margin-top:8px"><strong>%s · %s</strong> (%s) — <code>%s</code><br/>%s%s</div>`,
				html.EscapeString(c.ControlID), html.EscapeString(title), html.EscapeString(c.Layer),
				html.EscapeString(c.Status), html.EscapeString(c.Summary), evNote)
		}
		rows.WriteString(`</div>`)
	}
	var warnHTML strings.Builder
	if len(r.Warnings) > 0 {
		fmt.Fprintf(&warnHTML, `<div class="card warn"><h3>%s</h3><ul>`, html.EscapeString(t.warnTitle))
		for _, w := range r.Warnings {
			fmt.Fprintf(&warnHTML, `<li>%s</li>`, html.EscapeString(w))
		}
		warnHTML.WriteString(`</ul></div>`)
	}

	const reportCSS = `
*{box-sizing:border-box}
body{font-family:system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;background:#F5F5F4;color:#141414;padding:24px;margin:0;line-height:1.55;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.wrap{max-width:980px;margin:0 auto}
.hero,.card{background:#fff;border:1px solid #E5E5E5;border-radius:16px;padding:20px;margin-bottom:14px;break-inside:avoid;overflow-wrap:anywhere;word-break:break-word}
.hero h1{margin:6px 0 8px;font-size:24px;line-height:1.25}
.banner{border-radius:12px;padding:12px 14px;margin:14px 0;font-weight:600;font-size:14px;border:1px solid transparent}
.banner-red{background:#FEF2F2;border-color:#FECACA;color:#991B1B}
.banner-amber{background:#FFFBEB;border-color:#FDE68A;color:#92400E}
.banner-green{background:#ECFDF5;border-color:#A7F3D0;color:#065F46}
.kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin:14px 0 8px}
.kpi{appearance:none;text-align:left;cursor:pointer;background:#FAFAFA;border:1px solid #E5E5E5;border-radius:12px;padding:10px 12px;color:#141414;transition:border-color .15s,background .15s}
.kpi:hover{border-color:#A3A3A3}
.kpi[aria-pressed="true"]{background:#141414;color:#fff;border-color:#141414}
.kpi[aria-pressed="true"] .kpi-lbl{color:#D4D4D4}
.kpi-num{font-size:20px;font-weight:700;font-variant-numeric:tabular-nums;line-height:1.2}
.kpi-lbl{font-size:11px;color:#525252;margin-top:2px}
.kpi-red .kpi-num{color:#B91C1C}
.kpi-amber .kpi-num{color:#B45309}
.kpi-green .kpi-num{color:#15803D}
.kpi-blue .kpi-num{color:#1D4ED8}
.kpi[aria-pressed="true"] .kpi-num{color:#fff}
.filter-hint{font-size:12px;color:#5E5E5E;margin:4px 0 0}
.empty-state{text-align:center;color:#5E5E5E;padding:24px}
.warn{background:#FFFBEB;border-color:#F59E0B}
.finding-card.tone-classical_only{border-left:4px solid #DC2626}
.finding-card.tone-unknown{border-left:4px solid #D97706}
.finding-card.tone-observed_live{border-left:4px solid #16A34A}
.finding-card.tone-configured,.finding-card.tone-capable{border-left:4px solid #2563EB}
.head{display:flex;justify-content:space-between;gap:12px;align-items:flex-start;flex-wrap:wrap}
.head-main{min-width:0;flex:1}
.head h3{margin:4px 0;font-size:16px;line-height:1.35}
.sublabel{font-size:12px;color:#525252;margin-top:2px}
.cat{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;text-transform:uppercase;color:#5E5E5E}
.mono,code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;overflow-wrap:anywhere;word-break:break-word}
.pill{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;font-weight:700;padding:4px 10px;border-radius:999px;background:#F2F2F2;color:#3F3F46;white-space:nowrap}
.pill.observed_live{background:#DCFCE7;color:#166534}
.pill.configured,.pill.capable{background:#DBEAFE;color:#1E40AF}
.pill.classical_only{background:#FEE2E2;color:#991B1B}
.pill.unknown{background:#FEF3C7;color:#92400E}
.meta{background:#F8F8F8;border-radius:10px;padding:10px 12px;font-size:12px;line-height:1.65;overflow-wrap:anywhere;word-break:break-word}
.hero-top{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:4px}
.nav-links{display:flex;flex-wrap:wrap;gap:8px}
.nav-link{display:inline-flex;align-items:center;font-size:12px;font-weight:600;color:#1D4ED8;background:#EFF6FF;border:1px solid #BFDBFE;border-radius:999px;padding:4px 11px;text-decoration:none}
.nav-link:hover{background:#DBEAFE}
.nav-link.secondary{color:#27272A;background:#F4F4F5;border-color:#E4E4E7}
.nav-link.secondary:hover{background:#E4E4E7}
.footer{text-align:center;font-size:12px;color:#525252;margin:20px 0 8px;padding:14px 16px;background:#fff;border:1px solid #E5E5E5;border-radius:14px}
.footer-links{display:flex;justify-content:center;flex-wrap:wrap;gap:14px;margin-top:8px}
.footer-links a{color:#1D4ED8;text-decoration:none;font-weight:500}
.footer-links a:hover{text-decoration:underline}
@media print{body{background:#fff;padding:0}.hero,.card,.footer{border:1px solid #D4D4D4;box-shadow:none}.filter-hint,.nav-links{display:none}.finding-card[hidden]{display:block!important}}
`

	// Safe zero-DOM-injection filter script: reads pre-rendered data-state/data-risk attributes and toggles hidden/aria-pressed only.
	const filterScript = `(function(){var btns=document.querySelectorAll('button.kpi[data-filter]');var cards=document.querySelectorAll('.finding-card[data-state]');var empty=document.getElementById('filter-empty');if(!btns.length)return;function apply(key){var shown=0;for(var i=0;i<btns.length;i++){btns[i].setAttribute('aria-pressed',btns[i].getAttribute('data-filter')===key?'true':'false');}for(var j=0;j<cards.length;j++){var st=cards[j].getAttribute('data-state');var rk=cards[j].getAttribute('data-risk');var ok=(key==='all'||(key==='high'?rk==='high':st===key));cards[j].hidden=!ok;if(ok)shown++;}if(empty)empty.hidden=(shown>0||cards.length===0);}for(var k=0;k<btns.length;k++){btns[k].addEventListener('click',function(){apply(this.getAttribute('data-filter'));});}})();`
	scriptHashSum := sha256.Sum256([]byte(filterScript))
	scriptCSPHash := "sha256-" + base64.StdEncoding.EncodeToString(scriptHashSum[:])

	policySuffix := ""
	if r.EvaluatedPolicy != "" {
		if zh {
			policySuffix = " · 策略=" + r.EvaluatedPolicy
		} else {
			policySuffix = " · policy=" + r.EvaluatedPolicy
		}
	}
	redKpiFilter := "classical_only"
	redKpiCount := r.Coverage.ClassicalOnly
	if highRiskCount > redKpiCount {
		redKpiFilter = "high"
		redKpiCount = highRiskCount
	}

	const githubURL = "https://github.com/web-casa/updatetls"
	privacyText := LocalizePrivacyBoundary(r.PrivacyBoundary, r.RedactionMode, normLang)

	return fmt.Sprintf(`<!doctype html><html lang="%s"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src '%s'"/><title>%s — %s</title><style>%s</style></head><body><div class="wrap"><div class="hero"><div class="hero-top"><div class="cat">%s · %s=%s%s</div><div class="nav-links"><a class="nav-link" href="%s" target="_blank" rel="noopener noreferrer">%s ↗</a><a class="nav-link secondary" href="%s" target="_blank" rel="noopener noreferrer">%s ↗</a><a class="nav-link secondary" href="%s" target="_blank" rel="noopener noreferrer">%s ↗</a><a class="nav-link secondary" href="%s" target="_blank" rel="noopener noreferrer">%s ↗</a></div></div><h1>%s</h1><div class="mono">%s · %s %s (%s) · %s</div><div class="banner banner-%s">%s %s</div><div class="kpi-grid"><button type="button" class="kpi" data-filter="all" aria-pressed="true"><div class="kpi-num">%d</div><div class="kpi-lbl">%s</div></button><button type="button" class="kpi kpi-red" data-filter="%s" aria-pressed="false"><div class="kpi-num">%d</div><div class="kpi-lbl">%s</div></button><button type="button" class="kpi kpi-amber" data-filter="unknown" aria-pressed="false"><div class="kpi-num">%d</div><div class="kpi-lbl">%s</div></button><button type="button" class="kpi kpi-green" data-filter="observed_live" aria-pressed="false"><div class="kpi-num">%d</div><div class="kpi-lbl">%s</div></button><button type="button" class="kpi kpi-blue" data-filter="configured" aria-pressed="false"><div class="kpi-num">%d</div><div class="kpi-lbl">%s</div></button><button type="button" class="kpi kpi-blue" data-filter="capable" aria-pressed="false"><div class="kpi-num">%d</div><div class="kpi-lbl">%s</div></button></div><div class="filter-hint">%s</div><div class="mono" style="margin-top:10px">%s</div></div><div id="filter-empty" class="card empty-state" hidden>%s</div>%s%s<footer class="footer"><div>%s</div><div class="footer-links"><a href="%s" target="_blank" rel="noopener noreferrer">%s</a><a href="%s" target="_blank" rel="noopener noreferrer">%s</a><a href="%s" target="_blank" rel="noopener noreferrer">%s</a><a href="%s" target="_blank" rel="noopener noreferrer">%s</a></div></footer></div><script>%s</script></body></html>`,
		t.htmlLang,
		scriptCSPHash,
		html.EscapeString(t.titlePrefix), html.EscapeString(r.Hostname),
		reportCSS,
		html.EscapeString(t.heroEyebrow), html.EscapeString(t.redactionLbl), html.EscapeString(r.RedactionMode), html.EscapeString(policySuffix),
		t.homeURL, html.EscapeString(t.homeLbl),
		t.auditURL, html.EscapeString(t.auditLbl),
		t.genURL, html.EscapeString(t.genLbl),
		githubURL, html.EscapeString(t.githubLbl),
		html.EscapeString(r.Hostname),
		html.EscapeString(r.OS), html.EscapeString(t.kernelLbl), html.EscapeString(r.Kernel), html.EscapeString(r.Arch), html.EscapeString(r.ScannedAt),
		tone, verdictTag, html.EscapeString(verdictMsg),
		r.Coverage.TotalItems, html.EscapeString(t.kpiAll),
		redKpiFilter, redKpiCount, html.EscapeString(t.kpiClassical),
		r.Coverage.Unknown, html.EscapeString(t.kpiUnknown),
		r.Coverage.ObservedLive, html.EscapeString(t.kpiLive),
		r.Coverage.Configured, html.EscapeString(t.kpiConfigured),
		r.Coverage.Capable, html.EscapeString(t.kpiCapable),
		html.EscapeString(t.filterHint),
		html.EscapeString(privacyText),
		html.EscapeString(t.emptyFilter),
		rows.String(), warnHTML.String(),
		html.EscapeString(t.footerNote),
		t.homeURL, html.EscapeString(t.homeLbl),
		t.auditURL, html.EscapeString(t.auditLbl),
		t.genURL, html.EscapeString(t.genLbl),
		githubURL, html.EscapeString(t.githubLbl),
		filterScript,
	)
}
