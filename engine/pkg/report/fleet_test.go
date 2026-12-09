package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFleetLoadSummarizeAndCSVFormulaGuard(t *testing.T) {
	dir := t.TempDir()

	r1 := HostAuditReport{
		Schema:    AuditSchemaVersion,
		Hostname:  "web-prod-01",
		OS:        "Debian GNU/Linux 13 (trixie)",
		Arch:      "amd64",
		ScannedAt: "2026-12-09T10:00:00Z",
		Coverage:  AuditCoverage{ObservedLive: 2, Capable: 1, TotalItems: 3},
	}
	r2 := HostAuditReport{
		Schema:    AuditSchemaVersion,
		Hostname:  "=cmd|' /C calc'!A0", // adversarial CSV formula hostname
		OS:        "Rocky Linux 8.10",
		Arch:      "amd64",
		ScannedAt: "2026-12-09T10:05:00Z",
		Coverage:  AuditCoverage{ClassicalOnly: 1, TotalItems: 1},
		Findings: []AuditFinding{
			{Name: "OpenSSL 1.1.1k", Category: "Crypto Library", Version: "1.1.1k", EvidenceState: "classical_only", Remediation: "Upgrade to Rocky Linux 10"},
		},
	}
	b1, _ := json.Marshal(r1)
	b2, _ := json.Marshal(r2)
	_ = os.WriteFile(filepath.Join(dir, "h1.json"), b1, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "h2.json"), b2, 0o600)
	// Symlink must be skipped safely
	_ = os.Symlink(filepath.Join(dir, "h1.json"), filepath.Join(dir, "link.json"))

	reps, skipped, err := LoadReportsFromDir(dir)
	if err != nil {
		t.Fatalf("LoadReportsFromDir failed: %v", err)
	}
	if len(reps) != 2 || len(skipped) != 1 {
		t.Fatalf("expected 2 valid reports and 1 skipped symlink, got reps=%d skipped=%v", len(reps), skipped)
	}

	sum := BuildFleetSummary(reps, skipped)
	if sum.TotalAssets != 2 || sum.LivePQCAssets != 1 || sum.UpgradeNeeded != 1 || sum.TotalBlockers != 1 {
		t.Fatalf("unexpected fleet summary counts: %+v", sum)
	}

	csvOut := FormatFleetCSV(sum)
	if !strings.Contains(csvOut, "'=cmd|") {
		t.Fatalf("CSV formula injection must be neutralized with leading quote, got:\n%s", csvOut)
	}
	mdOut := FormatFleetMarkdown(sum)
	if !strings.Contains(mdOut, "web-prod-01") || !strings.Contains(mdOut, "Upgrade to Rocky Linux 10") {
		t.Fatalf("Markdown output missing expected fleet details:\n%s", mdOut)
	}
}
