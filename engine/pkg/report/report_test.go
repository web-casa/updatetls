package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCycloneDX16CBOMSemanticRegistry(t *testing.T) {
	rep := &HostAuditReport{
		Schema:       AuditSchemaVersion,
		ProbeVersion: "2.0.0-go1.27",
		Hostname:     "prod-db-01",
		OS:           "Debian 13",
		ScannedAt:    "2026-12-09T12:00:00Z",
		Findings: []AuditFinding{
			{
				ID:              "tls-1",
				Name:            "Nginx",
				Version:         "TLSv1.3",
				EvidenceState:   "observed_live",
				EvidenceKind:    "negotiated",
				Method:          "Go 1.27 TLS",
				Confidence:      "high",
				AlgorithmsFound: []string{"X25519MLKEM768", "ML-KEM-512", "ML-KEM-1024", "sntrup761x25519-sha512@openssh.com", "custom-kex-xyz"},
			},
		},
	}

	cbom, err := BuildCycloneDX16CBOM(rep)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := cbom["serialNumber"].(string)
	if !strings.HasPrefix(serial, "urn:uuid:") || strings.Contains(serial, "00000000-0000") {
		t.Fatalf("invalid serialNumber: %s", serial)
	}

	comps := cbom["components"].([]map[string]any)
	byRef := make(map[string]map[string]any)
	for _, c := range comps {
		byRef[c["bom-ref"].(string)] = c
	}

	// Verify ML-KEM-512 is level 1 and ML-KEM-1024 is level 5 (NOT flattened to 3!)
	checkLevel := func(ref string, wantPrim string, wantHasLevel bool, wantLevel int) {
		t.Helper()
		c, ok := byRef[ref]
		if !ok {
			t.Fatalf("missing component %s", ref)
		}
		cp := c["cryptoProperties"].(map[string]any)
		ap := cp["algorithmProperties"].(map[string]any)
		if ap["primitive"] != wantPrim {
			t.Fatalf("%s primitive = %v, want %s", ref, ap["primitive"], wantPrim)
		}
		lvl, hasLvl := ap["nistQuantumSecurityLevel"]
		if hasLvl != wantHasLevel {
			t.Fatalf("%s hasNISTLevel = %v, want %v (val=%v)", ref, hasLvl, wantHasLevel, lvl)
		}
		if wantHasLevel && lvl.(int) != wantLevel {
			t.Fatalf("%s nistQuantumSecurityLevel = %v, want %d", ref, lvl, wantLevel)
		}
	}

	checkLevel("crypto-ml-kem-512", "kem", true, 1)
	checkLevel("crypto-ml-kem-768", "kem", true, 3) // pulled in as constituent of X25519MLKEM768!
	checkLevel("crypto-ml-kem-1024", "kem", true, 5)
	checkLevel("crypto-x25519", "key-agree", true, 0)
	checkLevel("crypto-x25519mlkem768", "combiner", false, 0)
	checkLevel("crypto-sntrup761x25519-sha512", "combiner", false, 0)
	// Verify unknown ref starts with crypto-unknown-custom-kex-xyz- and avoids collisions (Pi P2-22)
	unknownRef := ""
	for ref := range byRef {
		if strings.HasPrefix(ref, "crypto-unknown-custom-kex-xyz-") {
			unknownRef = ref
		}
	}
	if unknownRef == "" {
		t.Fatalf("missing hashed unknown algorithm ref in %v", byRef)
	}
	checkLevel(unknownRef, "unknown", false, 0)

	// Verify zero dangling references in dependencies
	deps := cbom["dependencies"].([]map[string]any)
	for _, d := range deps {
		ref := d["ref"].(string)
		if _, ok := byRef[ref]; !ok {
			t.Fatalf("dangling dependency ref: %s", ref)
		}
		for _, target := range d["dependsOn"].([]string) {
			if _, ok := byRef[target]; !ok {
				t.Fatalf("dangling dependsOn target %s from %s", target, ref)
			}
		}
	}
}

func TestWriteArtifactsNoOverwriteAndFullRedaction(t *testing.T) {
	dir := t.TempDir()
	outDir := filepath.Join(dir, "audit-out")

	rep := &HostAuditReport{
		Schema:         AuditSchemaVersion,
		ProbeVersion:   "2.0.0-go1.27",
		Hostname:       "secret-prod-edge-07.corp.internal",
		OS:             "Rocky Linux 8.10",
		Kernel:         "4.18.0",
		Arch:           "amd64",
		ScannedAt:      "2026-12-09T12:00:00Z",
		ListenersFound: []string{"10.24.88.9:443 (tcp)", "127.0.0.1:443 (tcp)"},
		Findings: []AuditFinding{
			{
				ID:             "live-tls-1-10_24_88_9-443",
				Name:           "TLS 10.24.88.9:443 (secret-prod-edge-07.corp.internal)",
				Version:        "TLSv1.3",
				EvidenceState:  "observed_live",
				EvidenceKind:   "negotiated",
				EvidenceLabel:  "Observed Live",
				Method:         "Go 1.27 TLS",
				Source:         "10.24.88.9:443",
				Endpoint:       "https://10.24.88.9:443?sni=payments.corp.internal",
				Summary:        "Connected to payments.corp.internal on 10.24.88.9",
				EvidenceDetail: "cipher=TLS_AES_128_GCM_SHA256 subject=CN=prod edge,O=Payments Inc,C=US",
			},
			{
				ID:             "live-tls-2-10_24_88_90-443",
				Name:           "TLS 10.24.88.90:443",
				Version:        "TLSv1.3",
				EvidenceState:  "observed_live",
				EvidenceKind:   "negotiated",
				EvidenceLabel:  "Observed Live",
				Method:         "Go 1.27 TLS",
				Source:         "10.24.88.90:443",
				Endpoint:       "https://10.24.88.90:443",
				Summary:        "Second IP sharing prefix 10.24.88.9",
				EvidenceDetail: "cipher=TLS_AES_128_GCM_SHA256 subject=CN=second.corp.internal",
			},
		},
	}
	rep.RecomputeCoverage()
	rep.PopulateEvidenceModels()
	ApplyRedaction(rep, "full", []string{"payments.corp.internal"})

	// Verify prefix-collision ID redaction produced clean distinct IDs in BOTH Finding.ID and EvidenceModel.Asset.ServiceID (Pi P1-3 + Codex P1-1)
	if rep.Findings[0].ID != "live-tls-1-redacted-ip-1-443" || rep.Findings[1].ID != "live-tls-2-redacted-ip-2-443" {
		t.Fatalf("prefix IP redaction corrupted IDs: %q vs %q", rep.Findings[0].ID, rep.Findings[1].ID)
	}
	if rep.Findings[0].EvidenceModel.Asset.ServiceID != "live-tls-1-redacted-ip-1-443" || strings.Contains(rep.Findings[0].EvidenceModel.Asset.Product, "secret-prod-edge-07") {
		t.Fatalf("evidenceModel leaked sensitive identifier: %+v", rep.Findings[0].EvidenceModel.Asset)
	}

	// First write succeeds
	if err := WriteOfflineArtifacts(rep, WriteOptions{OutDir: outDir, Overwrite: false}); err != nil {
		t.Fatalf("initial write failed: %v", err)
	}
	// Second write without --overwrite MUST fail
	if err := WriteOfflineArtifacts(rep, WriteOptions{OutDir: outDir, Overwrite: false}); err == nil {
		t.Fatal("expected second write without Overwrite=true to fail")
	}
	// Write with --overwrite succeeds
	if err := WriteOfflineArtifacts(rep, WriteOptions{OutDir: outDir, Overwrite: true}); err != nil {
		t.Fatalf("overwrite write failed: %v", err)
	}

	// Verify ZERO leaks of sensitive strings (including multi-word spaced cert subject!) across ALL 4 artifacts
	for _, fn := range artifactFilenames {
		b, err := os.ReadFile(filepath.Join(outDir, fn))
		if err != nil {
			t.Fatal(err)
		}
		txt := string(b)
		for _, forbidden := range []string{"secret-prod-edge-07", "10.24.88.9", "10_24_88_9", "10.24.88.90", "10_24_88_90", "payments.corp.internal", "Payments Inc", "prod edge"} {
			if strings.Contains(txt, forbidden) {
				t.Fatalf("redaction leaked %q in %s", forbidden, fn)
			}
		}
	}
}

func TestDiffReportsExitCodesAndRegressions(t *testing.T) {
	base := &HostAuditReport{
		Schema:        AuditSchemaVersion,
		RedactionMode: "full",
		Hostname:      "[REDACTED-HOST]",
		Findings: []AuditFinding{
			{ID: "tls-443", Name: "HTTPS", EvidenceState: "classical_only", EvidenceKind: "negotiated", EvidenceLabel: "Classical"},
			{ID: "ssh-22", Name: "SSH", EvidenceState: "observed_live", EvidenceKind: "advertised", EvidenceLabel: "ML-KEM"},
			{ID: "old-svc", Name: "Old", EvidenceState: "capable", EvidenceKind: "binary_capability", EvidenceLabel: "Capable"},
		},
	}

	// Unchanged -> exit 0
	same := DiffReports(base, base)
	if same.ExitCode != DiffExitUnchanged || same.UnchangedCount != 3 {
		t.Fatalf("expected unchanged exit 0, got %+v", same)
	}

	// Improved + Regressed + Added + Removed -> exit 1
	after := &HostAuditReport{
		Schema:        AuditSchemaVersion,
		RedactionMode: "full",
		Hostname:      "[REDACTED-HOST]",
		Findings: []AuditFinding{
			{ID: "tls-443", Name: "HTTPS", EvidenceState: "observed_live", EvidenceKind: "negotiated", EvidenceLabel: "X25519MLKEM768"},
			{ID: "ssh-22", Name: "SSH", EvidenceState: "classical_only", EvidenceKind: "advertised", EvidenceLabel: "Classical"},
			{ID: "pg-5432", Name: "Postgres", EvidenceState: "observed_live", EvidenceKind: "negotiated", EvidenceLabel: "X25519MLKEM768"},
		},
	}
	diff := DiffReports(base, after)
	if diff.ExitCode != DiffExitChanged || len(diff.Improved) != 1 || len(diff.Regressed) != 1 || len(diff.Added) != 1 || len(diff.Removed) != 1 {
		t.Fatalf("unexpected diff classification: %+v", diff)
	}

	// Mismatched redaction -> exit 3 (incomparable)
	afterNoRedact := *after
	afterNoRedact.RedactionMode = "none"
	incomp := DiffReports(base, &afterNoRedact)
	if incomp.ExitCode != DiffExitIncomparable || incomp.Comparable {
		t.Fatalf("expected incomparable exit 3, got %+v", incomp)
	}

	// Pi P1-5 & P2-8: same-state algorithm change must be reported as ChangedOther (exit 1),
	// and classical_only -> unknown MUST be Regressed (NEVER Improved)!
	bAlg := &HostAuditReport{
		Schema: AuditSchemaVersion, RedactionMode: "none", Hostname: "h1",
		Findings: []AuditFinding{
			{ID: "tls-1", Name: "TLS", EvidenceState: "observed_live", EvidenceKind: "negotiated", EvidenceLabel: "Observed Live (X25519MLKEM768)", AlgorithmsFound: []string{"X25519MLKEM768"}},
			{ID: "tls-2", Name: "TLS2", EvidenceState: "classical_only", EvidenceKind: "negotiated", EvidenceLabel: "Classical", AlgorithmsFound: []string{"X25519"}},
		},
	}
	aAlg := &HostAuditReport{
		Schema: AuditSchemaVersion, RedactionMode: "none", Hostname: "h1",
		Findings: []AuditFinding{
			{ID: "tls-1", Name: "TLS", EvidenceState: "observed_live", EvidenceKind: "negotiated", EvidenceLabel: "Observed Live (SecP256r1MLKEM768)", AlgorithmsFound: []string{"SecP256r1MLKEM768"}},
			{ID: "tls-2", Name: "TLS2", EvidenceState: "unknown", EvidenceKind: "unknown", EvidenceLabel: "Handshake Failed / Unknown"},
		},
	}
	dAlg := DiffReports(bAlg, aAlg)
	if dAlg.ExitCode != DiffExitChanged || len(dAlg.ChangedOther) != 1 || len(dAlg.Regressed) != 1 || len(dAlg.Improved) != 0 {
		t.Fatalf("expected 1 ChangedOther + 1 Regressed (classical->unknown) + 0 Improved, got %+v", dAlg)
	}

	// RulesVersion mismatch must emit explicit diff warning
	bRule := *base
	aRule := *base
	bRule.RulesVersion = "updatetls.rules.2026-12-01.1"
	aRule.RulesVersion = "updatetls.rules.2026-12-09.1"
	dRule := DiffReports(&bRule, &aRule)
	if !strings.Contains(strings.Join(dRule.Warnings, " "), "rulesVersion") {
		t.Fatalf("expected rulesVersion mismatch warning, got %+v", dRule.Warnings)
	}
}

func TestCycloneDX17Fields(t *testing.T) {
	rep := &HostAuditReport{
		Schema:       AuditSchemaVersion,
		RulesVersion: "updatetls.rules.2026-12-09.1",
		ProbeVersion: "2.1.0",
		Hostname:     "srv-1",
		OS:           "Ubuntu 26.04 LTS",
		ScannedAt:    "2026-12-09T15:00:00Z",
		Findings: []AuditFinding{
			{
				ID: "live-tls-1", Name: "HTTPS", Version: "TLSv1.3",
				EvidenceState: "observed_live", EvidenceKind: "negotiated",
				Method: "Go 1.27", Confidence: "high",
				AlgorithmsFound: []string{"X25519MLKEM768", "MLKEM1024"},
			},
		},
	}
	cbom17, err := BuildCycloneDX17CBOM(rep)
	if err != nil {
		t.Fatal(err)
	}
	if cbom17["specVersion"] != "1.7" {
		t.Fatalf("expected specVersion 1.7, got %v", cbom17["specVersion"])
	}
	b, _ := json.Marshal(cbom17)
	s := string(b)
	for _, needle := range []string{`"algorithmFamily":"ML-KEM"`, `"ellipticCurve":"other/Curve25519"`, `"parameterSetIdentifier":"1024"`, `"classicalSecurityLevel":256`, `"updatetls:rules_version"`} {
		if !strings.Contains(s, needle) {
			t.Fatalf("CycloneDX 1.7 missing expected field %s in: %s", needle, s)
		}
	}
}

func TestEvidenceModelRedactionHomePathAndSemanticDiff(t *testing.T) {
	// 1. User home directory path MUST be redacted in --redact full mode
	r1 := &HostAuditReport{
		Schema:        AuditSchemaVersion,
		Hostname:      "app-node-1",
		AssetIdentity: BuildStableAssetIdentity("app-node-1", "mid-aaa-111", "org-salt", false),
		Findings: []AuditFinding{
			{
				ID:             "proc-go-proxy-abcd1234",
				Category:       "Listening Binary",
				Name:           "Go Service (proxy)",
				Version:        "go1.26.3",
				EvidenceState:  "capable",
				EvidenceKind:   "binary_capability",
				EvidenceLabel:  "Binary Capable",
				Method:         "Go debug/buildinfo on /proc/<pid>/exe",
				Source:         "/home/alice/bin/proxy",
				EvidenceDetail: "exe=/home/alice/bin/proxy build=go1.26.3",
				Confidence:     "high",
			},
			{
				ID:            "live-ssh-22",
				Category:      "Live SSH",
				Name:          "OpenSSH Daemon",
				Version:       "OpenSSH_10.0",
				EvidenceState: "observed_live",
				EvidenceKind:  "advertised",
				EvidenceLabel: "Advertised ML-KEM",
				Method:        "SSH KEXINIT",
				Confidence:    "high",
			},
		},
	}
	r1.PopulateEvidenceModels()
	if r1.Findings[0].EvidenceModel.Capability.Scope != "toolchain" || r1.Findings[0].EvidenceModel.Activation.Status != "unknown" {
		t.Fatalf("Go binary evidenceModel must separate toolchain capability from unknown activation: %+v", r1.Findings[0].EvidenceModel)
	}
	if r1.Findings[1].EvidenceModel.Verification.Status != "advertised_only" || r1.Findings[1].EvidenceModel.Activation.Status != "advertised" {
		t.Fatalf("SSH KEXINIT must be advertised_only, not negotiated: %+v", r1.Findings[1].EvidenceModel)
	}

	ApplyRedaction(r1, "full", nil)
	if strings.Contains(r1.Findings[0].Source, "alice") || strings.Contains(r1.Findings[0].EvidenceDetail, "alice") {
		t.Fatalf("full redaction MUST scrub /home/<user> path, got source=%q detail=%q", r1.Findings[0].Source, r1.Findings[0].EvidenceDetail)
	}

	// 2. Two DIFFERENT redacted hosts with distinct AssetIdentity MUST be Incomparable (exit 3)
	rOther := &HostAuditReport{
		Schema:        AuditSchemaVersion,
		RedactionMode: "full",
		Hostname:      "[REDACTED-HOST]",
		AssetIdentity: BuildStableAssetIdentity("app-node-2", "mid-bbb-222", "org-salt", true),
		Findings:      r1.Findings,
	}
	diffDifferentHosts := DiffReports(r1, rOther)
	if diffDifferentHosts.Comparable || diffDifferentHosts.ExitCode != DiffExitIncomparable {
		t.Fatalf("two different redacted hosts MUST be incomparable (exit 3), got: %+v", diffDifferentHosts)
	}

	// 3. capable -> observed_live on SAME host MUST classify as EvidenceStrengthened (NOT Improved!)
	rAfter := &HostAuditReport{
		Schema:        AuditSchemaVersion,
		RedactionMode: "full",
		Hostname:      "[REDACTED-HOST]",
		AssetIdentity: BuildStableAssetIdentity("app-node-1", "mid-aaa-111", "org-salt", true),
		Findings: []AuditFinding{
			{
				ID:            "proc-go-proxy-abcd1234",
				Name:          "Go Service (proxy)",
				EvidenceState: "observed_live",
				EvidenceKind:  "negotiated",
				EvidenceLabel: "Observed Live (X25519MLKEM768)",
			},
			r1.Findings[1],
		},
	}
	diffSame := DiffReports(r1, rAfter)
	if !diffSame.Comparable || len(diffSame.EvidenceStrengthened) != 1 || len(diffSame.Improved) != 0 {
		t.Fatalf("capable -> observed_live MUST be EvidenceStrengthened (not Improved): %+v", diffSame)
	}
}

func TestCodexReviewRegressions(t *testing.T) {
	// P1-2: single classical TLS negotiation must NOT assert unsupported/disabled/non_compliant
	clsTLS := &AuditFinding{
		ID:            "live-tls-1",
		Name:          "TLS 127.0.0.1:443",
		EvidenceState: "classical_only",
		EvidenceKind:  "negotiated",
		Confidence:    "high",
	}
	emTLS := DeriveEvidenceModel(clsTLS)
	if emTLS.Capability.Status != "unknown" || emTLS.Activation.Status != "unknown" || emTLS.PolicyResult != "unknown" {
		t.Fatalf("single classical TLS negotiation must stay conservative unknown, got: %+v", emTLS)
	}

	// P2-5: SSH interim PQC (sntrup761x25519) advertised + capable must stay advertised_only (NOT failed!)
	sshInterim := &AuditFinding{
		ID:              "live-ssh-22",
		Name:            "OpenSSH",
		EvidenceState:   "capable",
		EvidenceKind:    "advertised",
		AlgorithmsFound: []string{"sntrup761x25519-sha512"},
		Confidence:      "high",
	}
	emSSH := DeriveEvidenceModel(sshInterim)
	if emSSH.Verification.Status != "advertised_only" || emSSH.Capability.Status != "supported" || emSSH.Activation.Status != "advertised" || emSSH.PolicyResult != "unknown" {
		t.Fatalf("SSH interim PQC advertisement misclassified: %+v", emSSH)
	}

	// P1-1 (--redact-host) & P2-4 (Linux/macOS-spaced/Windows home paths across Warnings, Remediation, ID, EvidenceModel)
	rep := &HostAuditReport{
		Schema:   AuditSchemaVersion,
		Hostname: "edge-secret-01",
		Warnings: []string{
			`skipped /Users/Jane Doe/custom/bin/nginx`,
			`checked C:\Users\Alice Smith\tools\updatetls.exe and /home/bob build=1`,
		},
		Findings: []AuditFinding{
			{
				ID:             "proc-edge-secret-01-/home/bob/app",
				Name:           "App on edge-secret-01",
				Version:        "1.0",
				EvidenceState:  "capable",
				EvidenceKind:   "binary_capability",
				Source:         `C:\Users\Alice Smith\app.exe`,
				EvidenceDetail: `exe=/Users/Jane Doe/bin/app dir=/home/bob build=go1.27`,
				Remediation:    `Restart /Users/Jane Doe/bin/app on edge-secret-01`,
				Confidence:     "high",
			},
		},
	}
	rep.PopulateEvidenceModels()
	ApplyRedaction(rep, "full", nil)
	b, _ := json.Marshal(rep)
	s := string(b)
	for _, forbidden := range []string{"edge-secret-01", "Jane Doe", "Alice Smith", "/home/bob"} {
		if strings.Contains(s, forbidden) {
			t.Fatalf("full redaction leaked %q in serialized JSON: %s", forbidden, s)
		}
	}
	if !strings.Contains(rep.Warnings[1], "build=1") {
		t.Fatalf("user path regex over-consumed trailing tokens: %q", rep.Warnings[1])
	}

	// Verify host-only redaction also scrubs EvidenceModel.Asset
	repHost := &HostAuditReport{
		Schema:   AuditSchemaVersion,
		Hostname: "internal-db-99",
		Findings: []AuditFinding{
			{
				ID:            "svc-internal-db-99-5432",
				Name:          "Postgres on internal-db-99",
				EvidenceState: "configured",
				EvidenceKind:  "configured",
				Remediation:   "Reload internal-db-99",
			},
		},
	}
	repHost.PopulateEvidenceModels()
	ApplyRedaction(repHost, "host", nil)
	bh, _ := json.Marshal(repHost)
	if strings.Contains(string(bh), "internal-db-99") {
		t.Fatalf("host-only redaction leaked hostname in JSON: %s", string(bh))
	}
}

func TestSARIF210AndExplicitPolicyEvaluator(t *testing.T) {
	rep := &HostAuditReport{
		Schema:        AuditSchemaVersion,
		ProbeVersion:  "v2.7.0",
		Hostname:      "srv-policy-1",
		OS:            "Debian 13",
		Arch:          "arm64",
		ScannedAt:     "2026-12-10T01:00:00Z",
		RedactionMode: "none",
		AssetIdentity: BuildStableAssetIdentity("srv-policy-1", "mid-p1", "salt", false),
		Findings: []AuditFinding{
			{
				ID:              "live-tls-mlkem768",
				Category:        "Live TLS",
				Name:            "HTTPS 443",
				EvidenceState:   "observed_live",
				EvidenceKind:    "negotiated",
				Summary:         "Negotiated X25519MLKEM768",
				Source:          "127.0.0.1:443",
				AlgorithmsFound: []string{"X25519MLKEM768"},
				Confidence:      "high",
			},
			{
				ID:              "config-nginx",
				Category:        "Static Config",
				Name:            "Nginx",
				EvidenceState:   "classical_only",
				EvidenceKind:    "configured",
				Summary:         "Classical curve pin",
				Source:          "/etc/nginx/nginx.conf",
				AlgorithmsFound: []string{},
				Confidence:      "medium",
			},
		},
	}

	if err := ApplyPolicy(rep, "invalid-policy"); err == nil {
		t.Fatal("expected unsupported policy error")
	}

	if err := ApplyPolicy(rep, "nist-ir-8547"); err != nil {
		t.Fatal(err)
	}
	if rep.EvaluatedPolicy != "nist-ir-8547" {
		t.Fatalf("expected evaluatedPolicy=nist-ir-8547, got %q", rep.EvaluatedPolicy)
	}
	if rep.Findings[0].EvidenceModel.PolicyResult != "compliant" || rep.Findings[1].EvidenceModel.PolicyResult != "non_compliant" {
		t.Fatalf("unexpected NIST IR 8547 policy results: %+v vs %+v", rep.Findings[0].EvidenceModel, rep.Findings[1].EvidenceModel)
	}

	// CNSA 2.0 requires ML-KEM-1024, so ML-KEM-768 must NOT be compliant under CNSA 2.0!
	if err := ApplyPolicy(rep, "cnsa-2.0"); err != nil {
		t.Fatal(err)
	}
	if rep.Findings[0].EvidenceModel.PolicyResult != "non_compliant" {
		t.Fatalf("ML-KEM-768 must be non_compliant under CNSA 2.0, got %+v", rep.Findings[0].EvidenceModel)
	}

	// Verify SARIF 2.1.0 output structure (P2-7: without evaluated policy, observed_live MUST be informational, NOT pass!)
	repNoPol := &HostAuditReport{
		Schema: AuditSchemaVersion, ProbeVersion: "v2.7.0", Hostname: "h1", RedactionMode: "none",
		NamespaceNote: "Read-only mounted host root active (--host-root /home/alice/mnt).",
		Findings: []AuditFinding{
			{ID: "live-ssh", Category: "Live SSH", Name: "SSH", EvidenceState: "observed_live", EvidenceKind: "advertised", AlgorithmsFound: []string{"mlkem768x25519-sha256"}},
			{ID: "live-tls-c27", Category: "Live TLS", Name: "TLS", EvidenceState: "observed_live", EvidenceKind: "negotiated", Chrome2027Status: "affected"},
		},
	}
	repNoPol.PopulateEvidenceModels()
	sarifNoPol := BuildSARIF210(repNoPol)
	runsNoPol := sarifNoPol["runs"].([]map[string]any)
	resNoPol := runsNoPol[0]["results"].([]map[string]any)
	if resNoPol[0]["kind"] != "informational" {
		t.Fatalf("observed_live without evaluated policy must be SARIF informational (not pass), got %+v", resNoPol[0])
	}

	// P1-2: SSH advertisement must NOT earn NIST compliant; Chrome 2027 must evaluate structured Chrome2027Status
	if err := ApplyPolicy(repNoPol, "nist-ir-8547"); err != nil {
		t.Fatal(err)
	}
	if repNoPol.Findings[0].EvidenceModel.PolicyResult != "unknown" {
		t.Fatalf("SSH KEXINIT advertisement must stay unknown under nist-ir-8547, got %+v", repNoPol.Findings[0].EvidenceModel)
	}
	if err := ApplyPolicy(repNoPol, "chrome-2027"); err != nil {
		t.Fatal(err)
	}
	if repNoPol.Findings[1].EvidenceModel.PolicyResult != "non_compliant" {
		t.Fatalf("structured chrome2027Status=affected must be non_compliant under chrome-2027, got %+v", repNoPol.Findings[1].EvidenceModel)
	}

	// v2.8.0 P0-1 & Codex P1-3: Reserve non_compliant strictly for affected_all_paths;
	// keep unverified observed_p256_ca, mixed affected_partial_paths, and constrained_verified as unknown.
	c27Cases := []struct {
		status string
		want   string
	}{
		{"affected_all_paths", "non_compliant"},
		{"affected_partial_paths", "unknown"},
		{"observed_p256_ca", "unknown"},
		{"not_affected_verified", "compliant"},
		{"constrained_verified", "unknown"},
		{"unknown", "unknown"},
	}
	c27Rep := &HostAuditReport{Schema: AuditSchemaVersion, ProbeVersion: "v2.8.0", Hostname: "h-c27", RedactionMode: "none"}
	for _, tc := range c27Cases {
		c27Rep.Findings = append(c27Rep.Findings, AuditFinding{
			ID:               "c27-" + tc.status,
			Category:         "Live Endpoint (TLS)",
			Name:             tc.status,
			EvidenceState:    "observed_live",
			EvidenceKind:     "negotiated",
			Chrome2027Status: tc.status,
		})
	}
	if err := ApplyPolicy(c27Rep, "chrome-2027"); err != nil {
		t.Fatal(err)
	}
	for idx, tc := range c27Cases {
		if got := c27Rep.Findings[idx].EvidenceModel.PolicyResult; got != tc.want {
			t.Fatalf("chrome-2027 status %q: got policyResult=%q, want %q", tc.status, got, tc.want)
		}
	}

	// P2-5: NamespaceNote must be redacted in full mode
	ApplyRedaction(repNoPol, "full", nil)
	if strings.Contains(repNoPol.NamespaceNote, "alice") {
		t.Fatalf("NamespaceNote leaked user home path after full redaction: %q", repNoPol.NamespaceNote)
	}

	sarif := BuildSARIF210(rep)
	if sarif["version"] != "2.1.0" {
		t.Fatalf("expected SARIF 2.1.0, got %v", sarif["version"])
	}
	runs := sarif["runs"].([]map[string]any)
	results := runs[0]["results"].([]map[string]any)
	if len(results) != 2 || results[0]["level"] != "error" || results[0]["kind"] != "fail" {
		t.Fatalf("expected policy non_compliant finding to emit SARIF error/fail, got %+v", results)
	}
}

func TestPolicy_ExactCanonicalAllowlistExcludesCurveSM2MLKEM768(t *testing.T) {
	makeRep := func() *HostAuditReport {
		return &HostAuditReport{
			Findings: []AuditFinding{
				{
					ID:               "live-gm-tls13-sm2-pqc-1-127_0_0_1-443",
					Category:         "Live Endpoint (GM/T SM2+PQC)",
					Name:             "GM/T Endpoint 127.0.0.1:443 (sm2-pqc)",
					EvidenceState:    "observed_live",
					EvidenceKind:     "negotiated",
					Chrome2027Status: "unknown",
					AlgorithmsFound:  []string{"curveSM2MLKEM768", "TLS_SM4_GCM_SM3"},
				},
				{
					ID:               "live-tls-2-127_0_0_1-443",
					Category:         "Live Endpoint (TLS)",
					Name:             "TLS Endpoint",
					EvidenceState:    "observed_live",
					EvidenceKind:     "negotiated",
					Chrome2027Status: "not_affected_verified",
					AlgorithmsFound:  []string{"X25519MLKEM768"},
				},
			},
		}
	}

	rNIST := makeRep()
	if err := ApplyPolicy(rNIST, "nist-ir-8547"); err != nil {
		t.Fatal(err)
	}
	if rNIST.Findings[0].EvidenceModel.PolicyResult != "unknown" {
		t.Fatalf("curveSM2MLKEM768 MUST be unknown under nist-ir-8547, got %q", rNIST.Findings[0].EvidenceModel.PolicyResult)
	}
	if rNIST.Findings[1].EvidenceModel.PolicyResult != "compliant" {
		t.Fatalf("X25519MLKEM768 MUST be compliant under nist-ir-8547, got %q", rNIST.Findings[1].EvidenceModel.PolicyResult)
	}

	rCNSA := makeRep()
	if err := ApplyPolicy(rCNSA, "cnsa-2.0"); err != nil {
		t.Fatal(err)
	}
	if rCNSA.Findings[0].EvidenceModel.PolicyResult != "unknown" {
		t.Fatalf("curveSM2MLKEM768 MUST be unknown under cnsa-2.0, got %q", rCNSA.Findings[0].EvidenceModel.PolicyResult)
	}
	if rCNSA.Findings[1].EvidenceModel.PolicyResult != "non_compliant" {
		t.Fatalf("X25519MLKEM768 MUST be non_compliant under cnsa-2.0, got %q", rCNSA.Findings[1].EvidenceModel.PolicyResult)
	}

	rChrome := makeRep()
	if err := ApplyPolicy(rChrome, "chrome-2027"); err != nil {
		t.Fatal(err)
	}
	if rChrome.Findings[0].EvidenceModel.PolicyResult != "unknown" {
		t.Fatalf("GM finding MUST stay unknown under chrome-2027, got %q", rChrome.Findings[0].EvidenceModel.PolicyResult)
	}
}

func TestApplyRedactionStrict(t *testing.T) {
	rep := &HostAuditReport{
		Hostname: "prod-api-01.internal",
		Warnings: []string{"unit=secret-billing.service bound to 10.20.30.40:8443"},
		Findings: []AuditFinding{
			{
				ID:             "proc-secret_billing_worker-10_20_30_40",
				Category:       "Listening Binary",
				Name:           "Go Service (secret-billing-worker)",
				Source:         "/opt/secret-billing-worker/bin/secret-billing-worker",
				Summary:        "Listening binary secret-billing-worker uses Go 1.24",
				EvidenceDetail: "exe=/opt/secret-billing-worker/bin/secret-billing-worker pid=42 unit=secret-billing.service",
				EvidenceModel: &FindingEvidenceModel{
					Asset: FindingAsset{
						Type:      "process",
						Product:   "secret-billing-worker",
						ServiceID: "secret-billing.service",
					},
				},
			},
			{
				ID:             "proc-nginx-443",
				Category:       "Listening Binary",
				Name:           "ELF Listening Process (nginx)",
				Source:         "/usr/sbin/nginx",
				Summary:        "nginx listens on 443",
				EvidenceDetail: "pid=100 unit=nginx.service",
				EvidenceModel: &FindingEvidenceModel{
					Asset: FindingAsset{
						Type:      "process",
						Product:   "nginx",
						ServiceID: "nginx.service",
					},
				},
			},
		},
	}

	ApplyRedaction(rep, "strict", nil)

	if rep.RedactionMode != "strict" {
		t.Fatalf("expected RedactionMode=strict, got %q", rep.RedactionMode)
	}
	if rep.Hostname != "[REDACTED-HOST]" {
		t.Fatalf("expected hostname redacted, got %q", rep.Hostname)
	}
	// Custom unit & process MUST be scrubbed
	f0 := rep.Findings[0]
	for _, field := range []string{f0.Name, f0.Source, f0.Summary, f0.EvidenceDetail, f0.EvidenceModel.Asset.Product, f0.EvidenceModel.Asset.ServiceID, rep.Warnings[0]} {
		if strings.Contains(field, "secret-billing") {
			t.Fatalf("strict redaction leaked custom name in %q", field)
		}
	}
	if !strings.Contains(f0.EvidenceDetail, "unit=[REDACTED-UNIT-1]") {
		t.Fatalf("expected deterministic unit placeholder, got %q", f0.EvidenceDetail)
	}
	if !strings.Contains(f0.Name, "[REDACTED-PROC-1]") {
		t.Fatalf("expected deterministic proc placeholder, got %q", f0.Name)
	}
	// Standard infrastructure (nginx) MUST be preserved for remediation
	f1 := rep.Findings[1]
	if !strings.Contains(f1.Name, "nginx") || !strings.Contains(f1.EvidenceDetail, "unit=nginx.service") {
		t.Fatalf("standard infra daemon nginx must be preserved under strict redaction, got name=%q detail=%q", f1.Name, f1.EvidenceDetail)
	}
}
