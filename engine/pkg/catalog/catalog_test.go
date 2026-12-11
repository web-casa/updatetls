package catalog

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestCatalogLoadsAndEvaluatesPackagesFromSingleSource(t *testing.T) {
	doc := LoadMatrix()
	if doc.Schema != "updatetls.pqc-data.v2" || len(doc.Items) < 50 {
		t.Fatalf("unexpected catalog metadata: schema=%s items=%d", doc.Schema, len(doc.Items))
	}

	v := EvaluatePackage("libssl3t64", 3, 5, true)
	if !v.Matched || v.EvidenceState != "capable" || len(v.Algorithms) == 0 {
		t.Fatalf("expected OpenSSL 3.5+ package to be capable via catalog rules, got %+v", v)
	}

	v4 := EvaluatePackage("libssl4", 4, 1, true)
	if !v4.Matched || v4.EvidenceState != "capable" {
		t.Fatalf("expected OpenSSL 4.1 package to be capable, got %+v", v4)
	}

	vBackport := EvaluatePackage("openssl-libs", 3, 2, true)
	if !vBackport.Matched || vBackport.EvidenceState != "unknown" || vBackport.CapabilityStatus != "inferred" {
		t.Fatalf("expected OpenSSL < 3.5 to stay conservative unknown (distro backport safe), got %+v", vBackport)
	}

	vSSH99 := EvaluatePackage("openssh-server", 10, 0, true)
	if !vSSH99.Matched || vSSH99.EvidenceState != "capable" || vSSH99.Algorithms[0] != "mlkem768x25519-sha256" {
		t.Fatalf("expected OpenSSH 10.0 ML-KEM capable, got %+v", vSSH99)
	}

	vSSH92 := EvaluatePackage("openssh-server", 9, 2, true)
	if !vSSH92.Matched || vSSH92.EvidenceState != "capable" || vSSH92.Algorithms[0] != "sntrup761x25519-sha512" {
		t.Fatalf("expected OpenSSH 9.2 sntrup761 interim capable, got %+v", vSSH92)
	}

	if !IsTrackedPackage("libssl3t64") || !IsTrackedPackage("tongsuo") || !IsTrackedPackage("openssh-server") {
		t.Fatalf("expected core packages to be dynamically tracked from catalog")
	}
	if !IsTrackedPackage("libssl-quic81.4") || !IsTrackedPackage("postgresql-18") || !IsTrackedPackage("haproxy-awslc") || !IsTrackedPackage("awslc-libs") {
		t.Fatalf("expected dynamic/isolated crypto packages to be tracked via single-source IsTrackedPackage")
	}
	if IsTrackedPackage("postgresql-18-jit") || IsTrackedPackage("definitely-not-crypto") {
		t.Fatalf("unexpected non-crypto package marked tracked")
	}
}

func TestEvaluateVersion_SharedCrossLanguageParityCorpus(t *testing.T) {
	fixturePath := filepath.Join("..", "..", "..", "tests", "fixtures", "version-ranges", "cases.json")
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("failed reading shared version-ranges fixture %s: %v", fixturePath, err)
	}
	var doc struct {
		Cases []struct {
			Name      string `json:"name"`
			Product   string `json:"product"`
			Version   string `json:"version"`
			Distro    string `json:"distro"`
			Ecosystem string `json:"ecosystem"`
			Expect    struct {
				Matched           bool   `json:"matched"`
				ProductFamily     string `json:"productFamily"`
				MatrixSlug        string `json:"matrixSlug"`
				NormalizedVersion string `json:"normalizedVersion"`
				State             string `json:"state"`
				EvidenceState   string `json:"evidenceState"`
				MatchedRuleID   string `json:"matchedRuleId"`
				ParseConfidence string `json:"parseConfidence"`
				HasRequires     bool   `json:"hasRequires"`
			} `json:"expect"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid fixture JSON: %v", err)
	}
	if len(doc.Cases) < 30 {
		t.Fatalf("expected >= 30 parity cases, got %d", len(doc.Cases))
	}

	for _, tc := range doc.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			got := EvaluateVersion(VersionEvalRequest{
				Product:   tc.Product,
				Version:   tc.Version,
				Distro:    tc.Distro,
				Ecosystem: tc.Ecosystem,
			})
			if got.ActivationStatus != "unknown" {
				t.Fatalf("version check must never assert runtime activation, got %q", got.ActivationStatus)
			}
			if got.Matched != tc.Expect.Matched {
				t.Fatalf("matched: got %v want %v (%+v)", got.Matched, tc.Expect.Matched, got)
			}
			if tc.Expect.ProductFamily != "" && got.ProductFamily != tc.Expect.ProductFamily {
				t.Fatalf("productFamily: got %q want %q", got.ProductFamily, tc.Expect.ProductFamily)
			}
			if tc.Expect.MatrixSlug != "" && got.MatrixSlug != tc.Expect.MatrixSlug {
				t.Fatalf("matrixSlug: got %q want %q", got.MatrixSlug, tc.Expect.MatrixSlug)
			}
			if tc.Expect.NormalizedVersion != "" && got.NormalizedVersion != tc.Expect.NormalizedVersion {
				t.Fatalf("normalizedVersion: got %q want %q", got.NormalizedVersion, tc.Expect.NormalizedVersion)
			}
			if tc.Expect.State != "" && got.State != tc.Expect.State {
				t.Fatalf("state: got %q want %q (%+v)", got.State, tc.Expect.State, got)
			}
			if tc.Expect.EvidenceState != "" && got.EvidenceState != tc.Expect.EvidenceState {
				t.Fatalf("evidenceState: got %q want %q", got.EvidenceState, tc.Expect.EvidenceState)
			}
			if tc.Expect.MatchedRuleID != "" && got.MatchedRuleID != tc.Expect.MatchedRuleID {
				t.Fatalf("matchedRuleId: got %q want %q", got.MatchedRuleID, tc.Expect.MatchedRuleID)
			}
			if tc.Expect.ParseConfidence != "" && got.ParseConfidence != tc.Expect.ParseConfidence {
				t.Fatalf("parseConfidence: got %q want %q", got.ParseConfidence, tc.Expect.ParseConfidence)
			}
			if tc.Expect.HasRequires && len(got.Requires) == 0 {
				t.Fatalf("expected non-empty requires on %+v", got)
			}
		})
	}
}
