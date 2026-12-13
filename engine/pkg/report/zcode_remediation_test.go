package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRedactStrictShortProcWordBoundaryAndCompressedIPv6(t *testing.T) {
	rep := &HostAuditReport{
		Schema:   AuditSchemaVersion,
		Hostname: "Prod-Host.Internal",
		OS:       "Ubuntu 24.04",
		Findings: []AuditFinding{
			{
				ID:             "live-endpoint-10_0_0_5-443",
				Category:       "Listening Binary",
				Name:           "ELF Crypto Attribution (api)",
				EvidenceState:  "capable",
				Summary:        "Capability check for api on prod-host.internal and 2001:db8:: and ::ffff:10.0.0.5",
				EvidenceDetail: "proc=api addr=2001:db8::",
				EvidenceModel: &FindingEvidenceModel{
					Asset: FindingAsset{Type: "process", Product: "api"},
				},
			},
		},
	}

	ApplyRedaction(rep, "strict", []string{"Prod-Host.Internal"})
	if rep.RedactionMode != "strict" {
		t.Fatalf("expected redactionMode=strict, got %q", rep.RedactionMode)
	}
	if redactionRank("strict") != 3 {
		t.Fatalf("expected redactionRank(strict)==3, got %d", redactionRank("strict"))
	}
	f := rep.Findings[0]
	// "Capability" must NOT be corrupted by short process name "api"
	if !strings.Contains(f.Summary, "Capability") {
		t.Fatalf("P1-11 regression: short proc name 'api' corrupted 'Capability' -> %q", f.Summary)
	}
	// Case-insensitive hostname must be redacted
	if strings.Contains(strings.ToLower(f.Summary), "prod-host.internal") {
		t.Fatalf("expected case-insensitive hostname redaction, got %q", f.Summary)
	}
	// Compressed IPv6 2001:db8:: and ::ffff:10.0.0.5 must be redacted
	if strings.Contains(f.Summary, "2001:db8::") || strings.Contains(f.Summary, "10.0.0.5") {
		t.Fatalf("expected compressed IPv6 addresses redacted, got %q", f.Summary)
	}
}

func TestFormatDiffTextStripsANSI(t *testing.T) {
	d := &DiffResult{
		Comparable:      true,
		BeforeHostname:  "host\x1b[31mFAKE\x1b[0m",
		AfterHostname:   "host-clean",
		BeforeScannedAt: "2026-12-13T00:00:00Z",
		AfterScannedAt:  "2026-12-13T01:00:00Z",
		Regressed: []DiffEntry{
			{ID: "id\x1b[2J", Name: "svc\x1b[31m", BeforeLabel: "ok", AfterLabel: "bad\x1b[0m"},
		},
	}
	txt := FormatDiffText(d)
	if strings.Contains(txt, "\x1b") {
		t.Fatalf("P1-12 regression: FormatDiffText leaked ANSI escape sequence: %q", txt)
	}
}

func TestLoadReportFileRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.json")
	linkFile := filepath.Join(dir, "link.json")
	if err := os.WriteFile(realFile, []byte(`{"schema":"updatetls.audit.v1","hostname":"h"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realFile, linkFile); err != nil {
		t.Skip("symlink creation not permitted")
	}
	if _, err := LoadReportFile(linkFile); err == nil {
		t.Fatalf("P1-14 regression: LoadReportFile followed symlink")
	}
}

func TestRenderMarkdownEscapesBacktickAndImageInjection(t *testing.T) {
	rep := &HostAuditReport{
		Schema:   AuditSchemaVersion,
		Hostname: "evil`![tracker](https://attacker.example/x.png)`",
		OS:       "Linux",
		Findings: []AuditFinding{
			{
				ID:            "f1",
				Name:          "svc `![img](https://evil.test/p.png)`",
				Category:      "Live",
				EvidenceKind:  "observed_live",
				EvidenceLabel: "ok",
				Method:        "tls",
				Summary:       "summary ![x](https://evil.test/q.png)",
			},
		},
	}
	md := RenderMarkdown(rep)
	if strings.Contains(md, "![tracker]") || strings.Contains(md, "![img]") || strings.Contains(md, "![x]") {
		t.Fatalf("P1-16 regression: Markdown image injection not escaped: %s", md)
	}
}

func TestPolicyNonCompliantVisualParityAndCSPHash(t *testing.T) {
	rep := &HostAuditReport{
		Schema:          AuditSchemaVersion,
		Hostname:        "cnsa-host",
		OS:              "Linux",
		EvaluatedPolicy: "cnsa-2.0",
		Findings: []AuditFinding{
			{
				ID:            "live-443",
				Name:          "Live Endpoint https://127.0.0.1:443",
				Category:      "Live Endpoint",
				EvidenceState: "observed_live",
				EvidenceKind:  "observed_live",
				EvidenceLabel: "Observed Live (X25519MLKEM768)",
				Summary:       "Negotiated X25519MLKEM768",
				EvidenceModel: &FindingEvidenceModel{
					PolicyResult: "non_compliant",
				},
			},
		},
	}
	rep.RecomputeCoverage()
	htmlOut := RenderSelfContainedHTMLWithLang(rep, "en")
	if strings.Contains(htmlOut, "script-src 'unsafe-inline'") {
		t.Fatalf("P2-1 regression: HTML CSP still allows script-src 'unsafe-inline'")
	}
	if !strings.Contains(htmlOut, "script-src 'sha256-") {
		t.Fatalf("expected SHA-256 hash in HTML CSP script-src")
	}
	if !strings.Contains(htmlOut, "Policy Non-Compliant") || !strings.Contains(htmlOut, "policy=cnsa-2.0") {
		t.Fatalf("P1-13 regression: HTML report missing Policy Non-Compliant badge or evaluatedPolicy header")
	}
	if !strings.Contains(htmlOut, `data-filter="high"`) {
		t.Fatalf("expected red KPI filter switched to data-filter=\"high\" when policy non_compliant exceeds classical_only")
	}
}
