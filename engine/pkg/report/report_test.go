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
	ApplyRedaction(rep, "full", []string{"payments.corp.internal"})

	// Verify prefix-collision ID redaction produced clean distinct IDs (Pi P1-3)
	if rep.Findings[0].ID != "live-tls-1-redacted-ip-1-443" || rep.Findings[1].ID != "live-tls-2-redacted-ip-2-443" {
		t.Fatalf("prefix IP redaction corrupted IDs: %q vs %q", rep.Findings[0].ID, rep.Findings[1].ID)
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
	if len(dRule.Warnings) == 0 || !strings.Contains(dRule.Warnings[0], "rulesVersion") {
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
