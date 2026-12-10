package recipe

import (
	"strings"
	"testing"
)

func TestRenderAll10080CombinationsInvariants(t *testing.T) {
	polDoc, tmplDoc, _, err := CatalogData()
	if err != nil {
		t.Fatalf("CatalogData failed: %v", err)
	}
	if len(polDoc.OSProfiles) != 24 {
		t.Fatalf("expected 24 OS profiles, got %d", len(polDoc.OSProfiles))
	}
	if len(tmplDoc.Services) != 10 {
		t.Fatalf("expected 10 services, got %d", len(tmplDoc.Services))
	}
	if len(polDoc.Policies) != 7 {
		t.Fatalf("expected 7 policies (4 intl + 3 GM), got %d", len(polDoc.Policies))
	}
	if len(tmplDoc.Topologies) != 3 {
		t.Fatalf("expected 3 topologies, got %d", len(tmplDoc.Topologies))
	}

	langs := []string{"en", "zh"}
	count := 0
	for _, osProf := range polDoc.OSProfiles {
		for _, svc := range tmplDoc.Services {
			for _, pol := range polDoc.Policies {
				for _, topo := range tmplDoc.Topologies {
					for _, lang := range langs {
						count++
						res, err := RenderStrict(Request{
							OS:       osProf.ID,
							Service:  svc.ID,
							Policy:   pol.ID,
							Topology: topo.ID,
							Lang:     lang,
						})
						if err != nil {
							t.Fatalf("RenderStrict failed for %s|%s|%s|%s|%s: %v", osProf.ID, svc.ID, pol.ID, topo.ID, lang, err)
						}
						if res.VerdictTitle == "" || res.VerdictSummary == "" || res.ConfigPath == "" {
							t.Fatalf("empty core field on %s|%s|%s", osProf.ID, svc.ID, pol.ID)
						}
						if res.Actionable {
							if res.Artifact == nil || res.Artifact.Content == "" || !strings.HasPrefix(res.ArtifactHash, "sha256:") {
								t.Fatalf("actionable recipe missing artifact/hash on %s|%s|%s", osProf.ID, svc.ID, pol.ID)
							}
						} else {
							if res.Artifact != nil || res.ArtifactHash != "" {
								t.Fatalf("blocked recipe MUST NOT emit deployable artifact on %s|%s|%s", osProf.ID, svc.ID, pol.ID)
							}
							if pol.Track == "gm" {
								if res.Verdict != "workaround-available" {
									t.Fatalf("GM gateway-required blocked recipe must have workaround-available verdict on %s|%s|%s, got %q", osProf.ID, svc.ID, pol.ID, res.Verdict)
								}
							} else if res.Verdict != "crash-risk-upgrade-needed" {
								t.Fatalf("blocked recipe must have crash-risk-upgrade-needed verdict on %s|%s|%s, got %q", osProf.ID, svc.ID, pol.ID, res.Verdict)
							}
						}
						// GM track invariants: strict RFC 8998 must NOT leak curveSM2MLKEM768; TLCP must use enable_ntls
						if pol.ID == "gm-rfc8998" && res.Artifact != nil && strings.Contains(res.Artifact.Content, "curveSM2MLKEM768") {
							t.Fatalf("gm-rfc8998 strict profile must NOT emit experimental curveSM2MLKEM768 on %s|%s", osProf.ID, svc.ID)
						}
						if pol.ID == "gm-tlcp" && svc.ID == "tongsuo-gateway" && (res.Artifact == nil || !strings.Contains(res.Artifact.Content, "enable_ntls on;")) {
							t.Fatalf("tongsuo-gateway gm-tlcp must emit Tengine enable_ntls on; directive")
						}
						// Semantic invariant: pqc-required must NEVER emit classical curves or TLSv1.2
						if pol.ID == "pqc-required" && res.Artifact != nil {
							c := res.Artifact.Content
							if strings.Contains(c, "TLSv1.2") || strings.Contains(c, "VersionTLS12") || strings.Contains(c, "TLSv1_2") || strings.Contains(c, "tls1.2") {
								t.Fatalf("pqc-required leaked TLS 1.2 on %s|%s: %s", osProf.ID, svc.ID, c)
							}
							if strings.Contains(c, "prime256v1") || strings.Contains(c, "secp384r1") || strings.Contains(c, "P-256") || strings.Contains(c, "curve25519-sha256") {
								t.Fatalf("pqc-required leaked classical group on %s|%s: %s", osProf.ID, svc.ID, c)
							}
						}
					}
				}
			}
		}
	}
	if count != 24*10*7*3*2 {
		t.Fatalf("expected 10080 combinations, evaluated %d", count)
	}
}

func TestPerServiceCapabilityModel(t *testing.T) {
	// Debian 13 has native OpenSSL 3.5 + OpenSSH 10.0, but stock PG 17 (unsupported for ssl_groups!)
	pgDeb13, err := RenderStrict(Request{OS: "debian-13", Service: "postgresql", Policy: "pqc-required"})
	if err != nil {
		t.Fatal(err)
	}
	if pgDeb13.Actionable || pgDeb13.Variant != "non_native_strict_blocked" || pgDeb13.ServiceCapability != "unsupported" {
		t.Fatalf("expected Debian 13 PG pqc-required to be blocked, got actionable=%v variant=%s cap=%s", pgDeb13.Actionable, pgDeb13.Variant, pgDeb13.ServiceCapability)
	}

	// Ubuntu 26.04 has native PG 18+ AND pqc-preferred allows TLSv1.2 consistently
	pgUb26, err := RenderStrict(Request{OS: "ubuntu-2604", Service: "postgresql", Policy: "pqc-preferred"})
	if err != nil {
		t.Fatal(err)
	}
	if !pgUb26.Actionable || pgUb26.Variant != "native" || !strings.Contains(pgUb26.Artifact.Content, "ssl_min_protocol_version = 'TLSv1.2'") {
		t.Fatalf("expected Ubuntu 26.04 PG pqc-preferred native with TLSv1.2 fallback, got %+v", pgUb26)
	}

	// RHEL 9 is conservative unknown -> pqc-required blocked, pqc-preferred gets unknown_prereq_guard
	rhel9Req, err := RenderStrict(Request{OS: "rhel-9", Service: "nginx", Policy: "pqc-required"})
	if err != nil {
		t.Fatal(err)
	}
	if rhel9Req.Actionable || rhel9Req.ServiceCapability != "unknown" {
		t.Fatalf("expected RHEL 9 pqc-required blocked, got %+v", rhel9Req)
	}
	rhel9Pref, err := RenderStrict(Request{OS: "rhel-9", Service: "nginx", Policy: "pqc-preferred"})
	if err != nil {
		t.Fatal(err)
	}
	if rhel9Pref.Variant != "unknown_prereq_guard" {
		t.Fatalf("expected RHEL 9 pqc-preferred unknown_prereq_guard, got %q", rhel9Pref.Variant)
	}

	// Traefik & Envoy support pqc-required even on legacy EL8!
	for _, svc := range []string{"traefik", "envoy"} {
		res, err := RenderStrict(Request{OS: "almalinux-8", Service: svc, Policy: "pqc-required"})
		if err != nil {
			t.Fatal(err)
		}
		if !res.Actionable || res.Variant != "standalone" || !strings.Contains(res.Artifact.Content, "X25519MLKEM768") {
			t.Fatalf("expected %s on almalinux-8 pqc-required to be actionable standalone, got %+v", svc, res)
		}
	}

	// OpenSSH < 9.0 (Debian 11 / Alma 8) MUST NOT emit sntrup761 (Codex P1-6); OpenSSH 9.0-9.8 (Debian 12) gets interim_sntrup!
	deb11Ssh, err := RenderStrict(Request{OS: "debian-11", Service: "openssh", Policy: "pqc-preferred"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(deb11Ssh.Artifact.Content, "sntrup761") || strings.Contains(deb11Ssh.Artifact.Content, "mlkem") {
		t.Fatalf("Debian 11 OpenSSH 8.4 MUST NOT emit sntrup761/mlkem: %s", deb11Ssh.Artifact.Content)
	}
	deb12Ssh, err := RenderStrict(Request{OS: "debian-12", Service: "openssh", Policy: "pqc-preferred"})
	if err != nil {
		t.Fatal(err)
	}
	if deb12Ssh.Variant != "interim_sntrup" || !strings.Contains(deb12Ssh.Artifact.Content, "sntrup761") {
		t.Fatalf("Debian 12 OpenSSH 9.2 should get interim_sntrup: got variant=%s content=%s", deb12Ssh.Variant, deb12Ssh.Artifact.Content)
	}
}

func TestCatalogDataDeepCopyNoConcurrentRace(t *testing.T) {
	// Mutating slices/maps returned by CatalogData() concurrently with RenderStrict must neither race nor affect output (Codex P2-11).
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 20; i++ {
			p, tmpl, _, err := CatalogData()
			if err != nil {
				t.Errorf("CatalogData: %v", err)
				return
			}
			p.OSProfiles[0].ID = "mutated"
			p.Policies[0].TraefikCurves[0] = "MUTATED"
			tmpl.Services[0].Variants["native"] = VariantTemplate{}
		}
	}()
	for i := 0; i < 50; i++ {
		res, err := RenderStrict(Request{OS: "debian-13", Service: "nginx", Policy: "pqc-preferred"})
		if err != nil || !strings.Contains(res.Artifact.Content, "X25519MLKEM768") {
			t.Fatalf("RenderStrict affected by concurrent CatalogData mutation: err=%v res=%+v", err, res)
		}
	}
	<-done
}

func TestValidationErrorsFailClosed(t *testing.T) {
	cases := []struct {
		req      Request
		wantCode string
	}{
		{Request{Service: "nginx"}, "missing_os"},
		{Request{OS: "debian-13"}, "missing_service"},
		{Request{OS: "windows-95", Service: "nginx"}, "unknown_os"},
		{Request{OS: "debian-13", Service: "iis"}, "unknown_service"},
		{Request{OS: "debian-13", Service: "nginx", Policy: "legacy"}, "unknown_policy"},
		{Request{OS: "debian-13", Service: "nginx", Topology: "sat"}, "unknown_topology"},
		{Request{OS: "debian-13", Service: "nginx", Lang: "fr"}, "unknown_lang"},
	}
	for _, tc := range cases {
		_, err := RenderStrict(tc.req)
		ve, ok := IsValidationError(err)
		if !ok || ve.Code != tc.wantCode {
			t.Fatalf("req=%+v: got err=%v, want ValidationError code=%q", tc.req, err, tc.wantCode)
		}
	}
}
