package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestImportCBOM_SharedFixturesParityAndBaseMergeSecurity(t *testing.T) {
	trivyFixture := filepath.Join("..", "..", "..", "tests", "fixtures", "cbom", "trivy-1.7.json")
	cbomkitFixture := filepath.Join("..", "..", "..", "tests", "fixtures", "cbom", "cbomkit-1.6.json")

	// 1. Standalone Trivy 1.7 fixture parity with TS cbomImport.test.ts
	repTrivy, err := ImportAndMergeCBOMs(ImportCBOMOptions{CBOMPaths: []string{trivyFixture}})
	if err != nil {
		t.Fatalf("ImportAndMergeCBOMs(trivy) failed: %v", err)
	}
	if repTrivy.Hostname != "registry.example/app:v1" || len(repTrivy.Findings) != 5 {
		t.Fatalf("unexpected Trivy import: host=%q findings=%d", repTrivy.Hostname, len(repTrivy.Findings))
	}
	var tlsCAFound, smimeClean, incompleteClean bool
	for _, f := range repTrivy.Findings {
		switch f.Name {
		case "CN=Internal TLS SubCA":
			if f.Chrome2027Status == "observed_p256_ca" && f.Source == "etc/ssl/certs/internal-subca.pem" {
				tlsCAFound = true
			}
		case "CN=Internal SMIME SubCA":
			if f.Chrome2027Status == "" {
				smimeClean = true
			}
		case "CN=Incomplete Export Cert":
			if f.Chrome2027Status == "" && strings.Contains(f.EvidenceLabel, "Role Unknown") {
				incompleteClean = true
			}
		}
	}
	if !tlsCAFound || !smimeClean || !incompleteClean {
		t.Fatalf("Trivy fixture parity failed: tlsCA=%v smime=%v incomplete=%v", tlsCAFound, smimeClean, incompleteClean)
	}

	// 2. Standalone CBOMkit 1.6 fixture parity with TS cbomImport.test.ts
	repKit, err := ImportAndMergeCBOMs(ImportCBOMOptions{CBOMPaths: []string{cbomkitFixture}})
	if err != nil {
		t.Fatalf("ImportAndMergeCBOMs(cbomkit) failed: %v", err)
	}
	if repKit.Coverage.ClassicalOnly != 3 || repKit.Coverage.Capable != 1 || repKit.Coverage.Unknown != 0 {
		t.Fatalf("unexpected CBOMkit coverage: %+v", repKit.Coverage)
	}

	// 3. Monotonic redaction & AssetIdentity preservation when merging into a redacted --base report (Codex P1-7)
	tmpDir := t.TempDir()
	basePath := filepath.Join(tmpDir, "base-report.json")
	baseRep := &HostAuditReport{
		Schema:        AuditSchemaVersion,
		ProbeVersion:  "v2.9.0",
		ClientProfile: "go-tls-1.27",
		RedactionMode: "full",
		AssetIdentity: &HostAssetIdentity{AssetID: "host-0123456789abcdef", IdentitySource: "machine-id-hmac", Redacted: true, ScanID: "scan-1"},
		Hostname:      "[REDACTED-HOST]",
		OS:            "Debian 13",
		Kernel:        "6.12",
		Arch:          "amd64",
		ScannedAt:     "2026-12-10T00:00:00Z",
		Findings: []AuditFinding{
			{ID: "live-tls-1", Category: "Live Endpoint (TLS)", Name: "TLS", EvidenceState: "observed_live", EvidenceKind: "negotiated", AlgorithmsFound: []string{"X25519MLKEM768"}},
		},
	}
	baseBytes, _ := json.Marshal(baseRep)
	if err := os.WriteFile(basePath, baseBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(tmpDir, "merged-out")
	// Deliberately omit RedactFull=true; MUST stay "full" (never downgrade redacted base!)
	merged, err := ImportAndMergeCBOMs(ImportCBOMOptions{
		BaseReport: basePath,
		CBOMPaths:  []string{trivyFixture, cbomkitFixture},
		OutDir:     outDir,
		Policy:     "nist-ir-8547",
	})
	if err != nil {
		t.Fatalf("merged import failed: %v", err)
	}
	if merged.RedactionMode != "full" {
		t.Fatalf("monotonic redaction violated: got %q, want full", merged.RedactionMode)
	}
	if merged.AssetIdentity == nil || merged.AssetIdentity.AssetID != "host-0123456789abcdef" {
		t.Fatalf("base AssetIdentity was altered: %+v", merged.AssetIdentity)
	}
	// External CBOM findings must NEVER earn NIST IR 8547 runtime compliance
	for _, f := range merged.Findings {
		if strings.HasPrefix(f.ID, "cbom-") && f.EvidenceModel != nil && f.EvidenceModel.PolicyResult == "compliant" {
			t.Fatalf("external static CBOM finding must not earn nist-ir-8547 compliant: %+v", f)
		}
	}
	// Verify written artifacts are loadable by LoadReportFile & diff reports ImportedSources scope warning
	reloaded, err := LoadReportFile(filepath.Join(outDir, "report.json"))
	if err != nil {
		t.Fatalf("LoadReportFile failed on merged output: %v", err)
	}
	// Codex P1-1: Full-redacted merged JSON must NOT leak imported certificate subjects or issuers
	mergedRaw, _ := os.ReadFile(filepath.Join(outDir, "report.json"))
	if strings.Contains(string(mergedRaw), "CN=Internal TLS SubCA") || strings.Contains(string(mergedRaw), "CN=Root CA") {
		t.Fatalf("full-redacted merged report leaked imported certificate subject/issuer: %s", string(mergedRaw))
	}

	// Codex P1-2: Host-redacted standalone import must NOT leak hostname in importedSources[].sourceAsset
	hostRedacted, err := ImportAndMergeCBOMs(ImportCBOMOptions{CBOMPaths: []string{trivyFixture}, RedactHost: true})
	if err != nil {
		t.Fatalf("host-redacted import failed: %v", err)
	}
	hrBytes, _ := json.Marshal(hostRedacted)
	if strings.Contains(string(hrBytes), "registry.example/app:v1") {
		t.Fatalf("--redact-host leaked hostname in serialized JSON / importedSources: %s", string(hrBytes))
	}

	// Codex P2-7: Equal-count different CBOM sources (1 vs 1) MUST emit a scope-change warning in diff
	diffSwapped := DiffReports(repTrivy, repKit)
	if len(diffSwapped.Warnings) == 0 {
		t.Fatalf("expected DiffReports warning when comparing two different equal-count CBOM sources: %+v", diffSwapped)
	}

	diffRes := DiffReports(baseRep, reloaded)
	if len(diffRes.Warnings) == 0 {
		t.Fatalf("expected DiffReports warning when ImportedSources scope differs: %+v", diffRes)
	}

	// 4. Reject output directory aliasing an input file (Codex P1-9)
	aliasDir := filepath.Join(tmpDir, "alias-dir")
	_ = os.MkdirAll(aliasDir, 0o700)
	aliasBase := filepath.Join(aliasDir, "report.json")
	_ = os.WriteFile(aliasBase, baseBytes, 0o600)
	if _, err := ImportAndMergeCBOMs(ImportCBOMOptions{
		BaseReport: aliasBase,
		CBOMPaths:  []string{trivyFixture},
		OutDir:     aliasDir,
		Overwrite:  true,
	}); err == nil {
		t.Fatal("expected ImportAndMergeCBOMs to refuse overwriting input --base file via alias OutDir")
	}
}
