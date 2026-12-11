package report

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"strings"
)

// WriteOptions controls local artifact output security, CBOM spec version, selected formats, and overwrite behavior.
type WriteOptions struct {
	OutDir    string
	Overwrite bool
	CBOMSpec  string   // "1.7" (default) | "1.6"
	Formats   []string // Optional subset of artifact formats/filenames (empty or "all" writes all 5 artifacts)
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
	if outDir == "" || outDir == "." || outDir == "/" {
		return fmt.Errorf("refusing to write artifacts directly into unsafe directory %q", opts.OutDir)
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
		return fmt.Errorf("another updatetls write is in progress in %s (or stale %s exists): %w", outDir, writeLockName, lockErr)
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
		files["report.html"] = []byte(RenderSelfContainedHTML(r))
	}

	// 5. Two-phase atomic commit: stage & fsync ALL temp files first, then rename all, then fsync parent dir (Pi P2-1 & P2-2).
	staged := make(map[string]string, len(selectedNames))
	cleanupStaged := func() {
		for _, tmp := range staged {
			_ = root.Remove(tmp)
		}
	}

	for _, name := range selectedNames {
		tmpName, err := stageTempInRoot(root, name, files[name], opts.Overwrite)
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
	// Reject existing symlink destination inside root even when --overwrite is set
	if st, err := root.Lstat(finalName); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("refusing to overwrite symlink destination %s", finalName)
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
	fmt.Fprintf(&md, "# UpdateTLS Offline Host Observation — `%s`\n\n", r.Hostname)
	fmt.Fprintf(&md, "- **Schema:** `%s` (`%s`, redaction: `%s`)\n", r.Schema, r.ProbeVersion, r.RedactionMode)
	if r.EvaluatedPolicy != "" {
		fmt.Fprintf(&md, "- **Evaluated Policy:** `%s`\n", r.EvaluatedPolicy)
	}
	fmt.Fprintf(&md, "- **OS:** %s (`%s` / %s)\n", r.OS, r.Kernel, r.Arch)
	fmt.Fprintf(&md, "- **Scanned At (UTC):** `%s`\n", r.ScannedAt)
	fmt.Fprintf(&md, "- **Coverage:** %d Observed Live · %d Configured · %d Capable · %d Classical Negotiated · %d Unknown (Total %d)\n",
		r.Coverage.ObservedLive, r.Coverage.Configured, r.Coverage.Capable, r.Coverage.ClassicalOnly, r.Coverage.Unknown, r.Coverage.TotalItems)
	fmt.Fprintf(&md, "- **Privacy Boundary:** %s\n", r.PrivacyBoundary)
	if r.NamespaceNote != "" {
		fmt.Fprintf(&md, "- **Namespace Scope:** %s\n", r.NamespaceNote)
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
				evIDs = "`" + strings.Join(c.EvidenceIDs, "`, `") + "`"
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
	return strings.NewReplacer("|", "\\|", "\n", " ", "\r", "").Replace(s)
}

// RenderSelfContainedHTML produces a zero-external-resource HTML report with built-in @media print PDF layout.
func RenderSelfContainedHTML(r *HostAuditReport) string {
	var rows strings.Builder
	for _, f := range r.Findings {
		fmt.Fprintf(&rows,
			`<div class="card" id="finding-%s"><div class="head"><div><span class="cat">%s · %s · %s</span><h3>%s</h3><div class="mono">%s</div></div><span class="pill %s">%s</span></div><p>%s</p><div class="meta"><strong>Method:</strong> <code>%s</code> (%s)<br/><strong>Evidence:</strong> <code>%s</code><br/><strong>Limitations:</strong> %s<br/><strong>Next step:</strong> %s</div></div>`,
			html.EscapeString(f.ID), html.EscapeString(f.ID), html.EscapeString(f.Category), html.EscapeString(f.EvidenceKind),
			html.EscapeString(f.Name), html.EscapeString(f.Version),
			html.EscapeString(f.EvidenceState), html.EscapeString(f.EvidenceLabel),
			html.EscapeString(f.Summary),
			html.EscapeString(f.Method), html.EscapeString(f.Source),
			html.EscapeString(f.EvidenceDetail),
			html.EscapeString(f.Limitations), html.EscapeString(f.Remediation),
		)
	}
	if r.MiPing != nil {
		rows.WriteString(`<div class="card"><div class="cat">GB/T 39786-2021 &amp; GM/T 0115-2021 · MIPING TECHNICAL SELF-CHECK</div><h3>密评辅助自查映射（非正式测评报告）</h3>`)
		fmt.Fprintf(&rows, `<p class="meta">%s</p>`, html.EscapeString(r.MiPing.Disclaimer))
		for _, c := range r.MiPing.Controls {
			evNote := ""
			if len(c.EvidenceIDs) > 0 {
				evNote = fmt.Sprintf("<br/><strong>Evidence IDs:</strong> <code>%s</code>", html.EscapeString(strings.Join(c.EvidenceIDs, ", ")))
			}
			fmt.Fprintf(&rows, `<div class="meta" style="margin-top:8px"><strong>%s · %s</strong> (%s) — <code>%s</code><br/>%s%s</div>`,
				html.EscapeString(c.ControlID), html.EscapeString(c.Title), html.EscapeString(c.Layer),
				html.EscapeString(c.Status), html.EscapeString(c.Summary), evNote)
		}
		rows.WriteString(`</div>`)
	}
	var warnHTML strings.Builder
	if len(r.Warnings) > 0 {
		warnHTML.WriteString(`<div class="card warn"><h3>Warnings &amp; Scope Limits</h3><ul>`)
		for _, w := range r.Warnings {
			fmt.Fprintf(&warnHTML, `<li>%s</li>`, html.EscapeString(w))
		}
		warnHTML.WriteString(`</ul></div>`)
	}

	return fmt.Sprintf(`<!doctype html><html lang="en"><head><meta charset="utf-8"/><title>UpdateTLS Offline Report — %s</title><style>body{font-family:system-ui,-apple-system,sans-serif;background:#F6F6F6;color:#141414;padding:28px;margin:0}.wrap{max-width:940px;margin:0 auto}.hero,.card{background:#fff;border:1px solid #E5E5E5;border-radius:16px;padding:20px;margin-bottom:14px;break-inside:avoid}.warn{background:#FFFBEB;border-color:#F59E0B}.head{display:flex;justify-content:space-between;gap:12px;align-items:flex-start}.cat{font-family:ui-monospace,monospace;font-size:11px;text-transform:uppercase;color:#5E5E5E}.mono,code{font-family:ui-monospace,monospace;font-size:12px;word-break:break-all}.pill{font-family:ui-monospace,monospace;font-size:11px;font-weight:700;padding:4px 10px;border-radius:999px;background:#F2F2F2;white-space:nowrap}.observed_live{background:#E8FDE0;color:#1D8C00}.configured,.capable{background:#EEF4FF;color:#1D4ED8}.classical_only{background:#FEF2F2;color:#B91C1C}.meta{background:#F8F8F8;border-radius:10px;padding:10px 12px;font-size:12px;line-height:1.6}@media print{body{background:#fff;padding:0}.hero,.card{border:1px solid #D4D4D4;box-shadow:none}}</style></head><body><div class="wrap"><div class="hero"><div class="cat">UPDATETLS OFFLINE REPORT · ZERO TELEMETRY · REDACTION=%s</div><h1>%s</h1><div class="mono">%s · kernel %s (%s) · %s</div><p>Coverage: %d Observed Live · %d Configured · %d Capable · %d Classical Negotiated · %d Unknown (Total %d)</p><div class="mono">%s</div></div>%s%s</div></body></html>`,
		html.EscapeString(r.Hostname), html.EscapeString(r.RedactionMode), html.EscapeString(r.Hostname),
		html.EscapeString(r.OS), html.EscapeString(r.Kernel), html.EscapeString(r.Arch), html.EscapeString(r.ScannedAt),
		r.Coverage.ObservedLive, r.Coverage.Configured, r.Coverage.Capable, r.Coverage.ClassicalOnly, r.Coverage.Unknown, r.Coverage.TotalItems,
		html.EscapeString(r.PrivacyBoundary),
		rows.String(), warnHTML.String(),
	)
}
