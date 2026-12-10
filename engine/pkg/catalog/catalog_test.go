package catalog

import "testing"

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
}
