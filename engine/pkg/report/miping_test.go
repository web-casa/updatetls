package report

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestApplyPolicy_GMTTLCP_NoFalseCompliance(t *testing.T) {
	rep := &HostAuditReport{
		Schema: AuditSchemaVersion,
		Findings: []AuditFinding{
			{
				ID:               "live-tlcp-verified",
				Category:         "Live Endpoint (GM/T TLCP)",
				Name:             "GM/T Endpoint 127.0.0.1:443 (tlcp)",
				EvidenceState:    "classical_only",
				EvidenceKind:     "negotiated",
				CertVerifyStatus: "verified",
				AlgorithmsFound:  []string{"ECC_SM4_GCM_SM3", "SM2"},
			},
			{
				ID:               "live-tlcp-unverified",
				Category:         "Live Endpoint (GM/T TLCP)",
				Name:             "GM/T Endpoint 127.0.0.1:444 (tlcp)",
				EvidenceState:    "classical_only",
				EvidenceKind:     "negotiated",
				CertVerifyStatus: "unverified",
				AlgorithmsFound:  []string{"ECC_SM4_GCM_SM3", "SM2"},
			},
			{
				ID:              "live-tlcp-wire-only",
				Category:        "Live Endpoint (GM/T TLCP)",
				Name:            "GM/T Endpoint 127.0.0.1:445 (tlcp)",
				EvidenceState:   "classical_only",
				EvidenceKind:    "advertised",
				AlgorithmsFound: []string{"ECC_SM4_GCM_SM3"},
			},
			{
				ID:              "live-intl-tls",
				Category:        "Live Endpoint (TLS)",
				Name:            "TLS Endpoint 127.0.0.1:446",
				EvidenceState:   "observed_live",
				EvidenceKind:    "negotiated",
				AlgorithmsFound: []string{"X25519MLKEM768", "TLS_AES_128_GCM_SHA256"},
			},
			{
				ID:              "gm-cert-static-ok",
				Category:        "GM/T Certificate",
				Name:            "TLCP SM2 Dual-Cert Static Check",
				EvidenceState:   "capable",
				EvidenceKind:    "static_config",
				EvidenceLabel:   "SM2 Dual-Cert Structure OK (Unverified Signature)",
				AlgorithmsFound: []string{"SM2", "SM3WithSM2"},
			},
			{
				ID:              "gm-cert-static-bad",
				Category:        "GM/T Certificate",
				Name:            "TLCP SM2 Dual-Cert Static Check (Bad)",
				EvidenceState:   "classical_only",
				EvidenceKind:    "static_config",
				EvidenceLabel:   "SM2 Dual-Cert Violation (Duplicate Cert)",
				AlgorithmsFound: []string{"SM2"},
			},
			{
				ID:              "kernel-crypto-gmt",
				Category:        "Kernel Crypto (GM/T)",
				Name:            "Linux /proc/crypto GM/T Drivers",
				EvidenceState:   "capable",
				EvidenceKind:    "binary_capability",
				AlgorithmsFound: []string{"SM3", "SM4"},
			},
		},
	}

	if err := ApplyPolicy(rep, "gmt-tlcp"); err != nil {
		t.Fatalf("ApplyPolicy(gmt-tlcp) failed: %v", err)
	}

	want := map[string]string{
		"live-tlcp-verified":   "compliant",
		"live-tlcp-unverified": "unknown",       // unverified cert must NOT be compliant
		"live-tlcp-wire-only":  "unknown",       // wire ServerHello only must NOT be compliant
		"live-intl-tls":        "non_compliant", // live non-GM endpoint fails gmt-tlcp
		"gm-cert-static-ok":    "unknown",       // pure-Go unverified PEM must NOT be compliant (Codex P0-1)
		"gm-cert-static-bad":   "non_compliant", // explicit dual-cert violation
		"kernel-crypto-gmt":    "unknown",       // kernel registration must NOT be compliant (Codex P0-1)
	}
	for _, f := range rep.Findings {
		if got := f.EvidenceModel.PolicyResult; got != want[f.ID] {
			t.Errorf("finding %s: got policyResult=%q, want %q", f.ID, got, want[f.ID])
		}
	}
}

func TestApplyPolicy_GMTPQCDual_NoContradictoryPass(t *testing.T) {
	rep := &HostAuditReport{
		Schema: AuditSchemaVersion,
		Findings: []AuditFinding{
			{
				ID:               "live-sm2-mlkem-verified",
				Category:         "Live Endpoint (GM/T SM2+PQC)",
				EvidenceState:    "observed_live",
				EvidenceKind:     "negotiated",
				CertVerifyStatus: "verified",
				AlgorithmsFound:  []string{"curveSM2MLKEM768", "TLS_SM4_GCM_SM3"},
			},
			{
				ID:               "live-tlcp-classical",
				Category:         "Live Endpoint (GM/T TLCP)",
				EvidenceState:    "classical_only",
				EvidenceKind:     "negotiated",
				CertVerifyStatus: "verified",
				AlgorithmsFound:  []string{"ECC_SM4_GCM_SM3", "SM2"},
			},
			{
				ID:               "live-intl-mlkem",
				Category:         "Live Endpoint (TLS)",
				EvidenceState:    "observed_live",
				EvidenceKind:     "negotiated",
				CertVerifyStatus: "verified",
				AlgorithmsFound:  []string{"X25519MLKEM768", "TLS_AES_256_GCM_SHA384"},
			},
			{
				ID:               "live-intl-classical",
				Category:         "Live Endpoint (TLS)",
				EvidenceState:    "classical_only",
				EvidenceKind:     "negotiated",
				CertVerifyStatus: "verified",
				AlgorithmsFound:  []string{"X25519", "TLS_AES_128_GCM_SHA256"},
			},
		},
	}

	if err := ApplyPolicy(rep, "gmt-pqc-dual"); err != nil {
		t.Fatalf("ApplyPolicy(gmt-pqc-dual) failed: %v", err)
	}

	want := map[string]string{
		"live-sm2-mlkem-verified": "compliant",
		"live-tlcp-classical":     "unknown",       // GM only, not quantum-resistant
		"live-intl-mlkem":         "unknown",       // PQC only, not GM (Codex P1-3)
		"live-intl-classical":     "non_compliant", // neither GM nor PQC
	}
	for _, f := range rep.Findings {
		if got := f.EvidenceModel.PolicyResult; got != want[f.ID] {
			t.Errorf("finding %s: got policyResult=%q, want %q", f.ID, got, want[f.ID])
		}
	}
}

func TestMiPingAssessmentAndFullCanaryRedaction(t *testing.T) {
	canaryHost := "gov-core-prod-88"
	canaryIP := "10.88.77.66"
	canarySNI := "secret-gm-portal.internal.gov.cn"
	canaryUser := "zhangsan_ops"

	rep := &HostAuditReport{
		Schema:        AuditSchemaVersion,
		ProbeVersion:  "v2.12.0-test",
		RedactionMode: "none",
		Hostname:      canaryHost,
		OS:            "openEuler 24.03 LTS",
		Kernel:        "6.6.0",
		Arch:          "arm64",
		ScannedAt:     "2026-12-10T10:00:00Z",
		Xinchuang: &XinchuangHostInfo{
			Provenance:      "live_host",
			CPUVendor:       "Kunpeng (ARM implementer 0x48)",
			GMKernelStatus:  "available",
			SM3Drivers:      []string{"sm3-ce"},
			SM4Drivers:      []string{"sm4-ce", "sm4-custom-" + canaryIP},
			PKCS11Modules:   []string{"/home/" + canaryUser + "/custom.module"},
			PCIAccelerators: []string{"0x19e5:0xa255 (HiSilicon SEC candidate)"},
			Notes:           []string{"Observed on " + canaryHost + " (" + canaryIP + ")"},
		},
		Findings: []AuditFinding{
			{
				ID:               "live-tlcp-10_88_77_66-443",
				Category:         "Live Endpoint (GM/T TLCP)",
				Name:             "GM/T Endpoint " + canaryIP + ":443 (tlcp)",
				EvidenceState:    "classical_only",
				EvidenceKind:     "negotiated",
				CertVerifyStatus: "verified",
				Summary:          "Verified TLCP on " + canarySNI + " (" + canaryIP + ")",
				EvidenceDetail:   "host=" + canaryHost + " sign_subject=CN=" + canarySNI + ",O=SecretOrg",
				AlgorithmsFound:  []string{"ECC_SM4_GCM_SM3", "SM2"},
			},
			{
				ID:              "kernel-crypto-gmt",
				Category:        "Kernel Crypto (GM/T)",
				Name:            "Linux /proc/crypto GM/T Drivers",
				EvidenceState:   "capable",
				EvidenceKind:    "binary_capability",
				Source:          "/home/" + canaryUser + "/proc/crypto",
				AlgorithmsFound: []string{"SM3", "SM4"},
			},
		},
	}

	rep.MiPing = BuildMiPingAssessment(rep)
	if rep.MiPing == nil || len(rep.MiPing.Controls) != 5 {
		t.Fatalf("expected 5 MiPing controls, got %+v", rep.MiPing)
	}
	// Verify NET-01 caps at evidence_partial (server-only cert check does not prove mutual auth)
	if rep.MiPing.Controls[0].ControlID != "NET-01" || rep.MiPing.Controls[0].Status != "evidence_partial" {
		t.Fatalf("NET-01 must cap at evidence_partial for server-only verify, got %+v", rep.MiPing.Controls[0])
	}
	// Verify DEV-01 is ALWAYS manual_review_required
	if rep.MiPing.Controls[4].ControlID != "DEV-01" || rep.MiPing.Controls[4].Status != "manual_review_required" {
		t.Fatalf("DEV-01 must stay manual_review_required, got %+v", rep.MiPing.Controls[4])
	}

	if err := ApplyPolicy(rep, "gmt-tlcp"); err != nil {
		t.Fatal(err)
	}
	ApplyRedaction(rep, "full", []string{canarySNI})

	// Verify EvidenceIDs referential integrity AFTER redaction (Codex P1-7)
	findingIDs := map[string]bool{}
	for _, f := range rep.Findings {
		findingIDs[f.ID] = true
	}
	for _, c := range rep.MiPing.Controls {
		for _, eid := range c.EvidenceIDs {
			if !findingIDs[eid] {
				t.Errorf("control %s references dangling EvidenceID %q not present in redacted Findings %v", c.ControlID, eid, findingIDs)
			}
		}
	}

	// Verify ZERO canary leaks across JSON, Markdown, HTML, CBOM, SARIF
	jsonBytes, _ := json.Marshal(rep)
	cbomObj, err := BuildCycloneDXCBOM(rep, "1.7")
	if err != nil {
		t.Fatalf("BuildCycloneDXCBOM failed: %v", err)
	}
	cbomBytes, _ := json.Marshal(cbomObj)
	sarifBytes, _ := json.Marshal(BuildSARIF210(rep))
	artifacts := map[string]string{
		"report.json": string(jsonBytes),
		"report.md":   RenderMarkdown(rep),
		"report.html": RenderSelfContainedHTML(rep),
		"cbom.json":   string(cbomBytes),
		"sarif.json":  string(sarifBytes),
	}
	for name, body := range artifacts {
		for _, canary := range []string{canaryHost, canaryIP, "10_88_77_66", canarySNI, canaryUser, "SecretOrg"} {
			if strings.Contains(body, canary) {
				t.Errorf("canary %q leaked in %s!", canary, name)
			}
		}
	}
}
