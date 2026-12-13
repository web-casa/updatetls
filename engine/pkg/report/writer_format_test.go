package report

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseArtifactFormats(t *testing.T) {
	cases := []struct {
		raw     string
		want    []string
		wantErr bool
	}{
		{"", artifactFilenames, false},
		{"all", artifactFilenames, false},
		{"html,cdx", []string{"cbom.cyclonedx.json", "report.html"}, false},
		{"json,html,cdx", []string{"report.json", "cbom.cyclonedx.json", "report.html"}, false},
		{"markdown,sarif,cbom", []string{"cbom.cyclonedx.json", "report.sarif.json", "report.md"}, false},
		{"html,all", artifactFilenames, false},
		{"all,xml", nil, true},
		{"html,xml", nil, true},
		{" , , ", nil, true},
	}

	for _, tc := range cases {
		got, err := ParseArtifactFormats(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("ParseArtifactFormats(%q) expected error, got %v", tc.raw, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("ParseArtifactFormats(%q) unexpected error: %v", tc.raw, err)
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("ParseArtifactFormats(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestWriteOfflineArtifactsSelectiveFormats(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "selective-out")
	rep := &HostAuditReport{
		Schema:       AuditSchemaVersion,
		ProbeVersion: "2.16.0",
		Hostname:     "test-host",
		OS:           "Debian 13",
		Arch:         "amd64",
		Findings:     []AuditFinding{},
	}

	err := WriteOfflineArtifacts(rep, WriteOptions{
		OutDir:    outDir,
		Overwrite: false,
		Formats:   []string{"html", "cdx"},
	})
	if err != nil {
		t.Fatalf("WriteOfflineArtifacts selective failed: %v", err)
	}

	for _, mustExist := range []string{"report.html", "cbom.cyclonedx.json"} {
		st, err := os.Stat(filepath.Join(outDir, mustExist))
		if err != nil {
			t.Fatalf("expected %s to exist: %v", mustExist, err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 permissions on %s, got %04o", mustExist, st.Mode().Perm())
		}
	}

	for _, mustNotExist := range []string{"report.json", "report.md", "report.sarif.json"} {
		if _, err := os.Stat(filepath.Join(outDir, mustNotExist)); !os.IsNotExist(err) {
			t.Fatalf("expected %s NOT to exist when --format html,cdx is set", mustNotExist)
		}
	}

	// Writing a disjoint format ("json") without --overwrite must succeed because report.json does not exist yet.
	if err := WriteOfflineArtifacts(rep, WriteOptions{
		OutDir:    outDir,
		Overwrite: false,
		Formats:   []string{"json"},
	}); err != nil {
		t.Fatalf("expected disjoint format write to succeed without --overwrite, got: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "report.json")); err != nil {
		t.Fatalf("expected report.json to exist after second write: %v", err)
	}
}

func TestRenderSelfContainedHTMLSecuritySortingAndI18n(t *testing.T) {
	rep := &HostAuditReport{
		Schema:          AuditSchemaVersion,
		ProbeVersion:    "2.19.0",
		Hostname:        `host"><img onerror=alert(1)>`,
		OS:              "Ubuntu 24.04",
		Kernel:          "6.8.0",
		Arch:            "amd64",
		ScannedAt:       "2026-12-13T00:00:00Z",
		RedactionMode:   "full",
		PrivacyBoundary: "Zero telemetry",
		Coverage: AuditCoverage{
			ObservedLive:  1,
			ClassicalOnly: 1,
			Unknown:       1,
			TotalItems:    3,
		},
		Findings: []AuditFinding{
			{
				ID:            "live-ok",
				Category:      "Live Endpoint",
				Name:          "Nginx 443",
				EvidenceState: "observed_live",
				EvidenceKind:  "negotiated",
				EvidenceLabel: "X25519MLKEM768",
				Summary:       "Live PQC verified",
			},
			{
				ID:            "weird-state",
				Category:      "Custom",
				Name:          `Service </div><script>alert(1)</script>`,
				EvidenceState: `injected" onclick="x()`,
				EvidenceKind:  "config",
				EvidenceLabel: "Unverified",
				Summary:       "Unknown state",
			},
			{
				ID:            "classic-risk",
				Category:      "Live Endpoint",
				Name:          "Legacy 8443",
				EvidenceState: "classical_only",
				EvidenceKind:  "negotiated",
				EvidenceLabel: "X25519 only",
				Summary:       "Classical only negotiated",
				Remediation:   "Upgrade OpenSSL to 3.5+",
			},
		},
	}

	origOrder := []string{rep.Findings[0].ID, rep.Findings[1].ID, rep.Findings[2].ID}
	htmlZh := RenderSelfContainedHTMLWithLang(rep, "zh")

	// 1. Original r.Findings slice order MUST NOT be mutated
	gotOrder := []string{rep.Findings[0].ID, rep.Findings[1].ID, rep.Findings[2].ID}
	if !reflect.DeepEqual(gotOrder, origOrder) {
		t.Fatalf("RenderSelfContainedHTMLWithLang mutated r.Findings order: got %v want %v", gotOrder, origOrder)
	}

	// 2. Zero external subresources (only official static navigation anchors allowed, never src/link/fetch)
	for _, forbidden := range []string{"src=", "<link", "@import", "url(http", "fetch("} {
		if strings.Contains(htmlZh, forbidden) {
			t.Fatalf("offline HTML must not load external subresource %q", forbidden)
		}
	}
	for _, wantLink := range []string{`href="https://updatetls.com/zh/"`, `href="https://updatetls.com/zh/audit/"`, `href="https://updatetls.com/zh/generator/"`, `href="https://github.com/web-casa/updatetls"`} {
		if !strings.Contains(htmlZh, wantLink) {
			t.Fatalf("expected official navigation link %s in zh HTML", wantLink)
		}
	}

	// 3. Strict CSP, viewport, and XSS escaping
	if !strings.Contains(htmlZh, `Content-Security-Policy`) || !strings.Contains(htmlZh, `name="viewport"`) {
		t.Fatalf("expected CSP and viewport meta tags in offline HTML")
	}
	if strings.Contains(htmlZh, `<img onerror=`) || strings.Contains(htmlZh, `<script>alert(1)</script>`) {
		t.Fatalf("XSS payload was not properly HTML-escaped")
	}
	if strings.Contains(htmlZh, `onclick="x()"`) {
		t.Fatalf("untrusted EvidenceState was interpolated into attributes")
	}

	// 4. Risk-first visual order: classic-risk before weird-state before live-ok
	idxClassic := strings.Index(htmlZh, `id="finding-classic-risk"`)
	idxWeird := strings.Index(htmlZh, `id="finding-weird-state"`)
	idxLive := strings.Index(htmlZh, `id="finding-live-ok"`)
	if idxClassic < 0 || idxWeird < 0 || idxLive < 0 || !(idxClassic < idxWeird && idxWeird < idxLive) {
		t.Fatalf("expected risk-sorted HTML order classic < unknown < live, got indices %d, %d, %d", idxClassic, idxWeird, idxLive)
	}

	// 5. Localization checks
	if !strings.Contains(htmlZh, `lang="zh-CN"`) || !strings.Contains(htmlZh, `仅传统加密（需升级）`) {
		t.Fatalf("expected Chinese localized labels in zh HTML output")
	}
	htmlEn := RenderSelfContainedHTML(rep)
	if !strings.Contains(htmlEn, `lang="en"`) || !strings.Contains(htmlEn, `Classical Only (Upgrade)`) {
		t.Fatalf("expected English localized labels in default HTML output")
	}
}

func TestRenderTerminalStripsControlChars(t *testing.T) {
	rep := &HostAuditReport{
		GoRuntime:     "go1.25.0",
		RedactionMode: "none",
		Hostname:      "evil\x1b[2J\x1b[31mhost\rFAKE",
		OS:            "Linux\x1b]0;pwn\x07",
		Kernel:        "6.8\x00",
		Arch:          "amd64",
		Coverage:      AuditCoverage{ClassicalOnly: 1, TotalItems: 1},
		Findings: []AuditFinding{
			{
				ID:            "f1",
				Name:          "svc\x1b[32mPASS",
				EvidenceState: "classical_only",
				EvidenceLabel: "X25519\r\nOK",
				Remediation:   "upgrade\x1b[1mnow",
			},
		},
	}

	plain := RenderTerminalSummary(rep, "zh", false, "./out\x1b[31m", []string{"report.html"})
	if strings.Contains(plain, "\x1b") || strings.Contains(plain, "\x00") || strings.Contains(plain, "\r") {
		t.Fatalf("plain terminal summary leaked ESC/control bytes: %q", plain)
	}
	if !strings.Contains(plain, "优先修复项") || !strings.Contains(plain, "https://updatetls.com/zh/generator/") {
		t.Fatalf("expected Chinese terminal summary with generator link, got: %s", plain)
	}
}

func TestParseLang(t *testing.T) {
	if got, err := ParseLang("zh"); err != nil || got != "zh" {
		t.Fatalf("ParseLang(zh) = %q, %v", got, err)
	}
	if got, err := ParseLang("en"); err != nil || got != "en" {
		t.Fatalf("ParseLang(en) = %q, %v", got, err)
	}
	if _, err := ParseLang("fr"); err == nil {
		t.Fatalf("expected error for unsupported --lang value")
	}
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	if got, err := ParseLang("auto"); err != nil || got != "zh" {
		t.Fatalf("ParseLang(auto) with LC_ALL=zh_CN.UTF-8 = %q, %v", got, err)
	}
	t.Setenv("LC_ALL", "C")
	t.Setenv("LC_MESSAGES", "")
	t.Setenv("LANG", "en_US.UTF-8")
	if got, err := ParseLang("auto"); err != nil || got != "en" {
		t.Fatalf("ParseLang(auto) with LANG=en_US.UTF-8 = %q, %v", got, err)
	}
}
