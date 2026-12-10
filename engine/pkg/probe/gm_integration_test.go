//go:build cgo && tongsuo

package probe

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/updatetls/updatetls/engine/pkg/tlcp"
)

func locateTongsuoForProbeTest(t *testing.T) (string, string) {
	t.Helper()
	candidates := []string{os.Getenv("TONGSUO_BIN")}
	if p := os.Getenv("TONGSUO_PREFIX"); p != "" {
		candidates = append(candidates, filepath.Join(p, "bin", "openssl"))
	}
	candidates = append(candidates, "/opt/tongsuo/bin/openssl")
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates, filepath.Join(home, ".local", "tongsuo-8.5.0", "bin", "openssl"))
	}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			prefix := filepath.Dir(filepath.Dir(c))
			libDir := filepath.Join(prefix, "lib")
			if _, err64 := os.Stat(filepath.Join(prefix, "lib64", "libssl.so.3")); err64 == nil {
				libDir = filepath.Join(prefix, "lib64")
			}
			return c, libDir
		}
	}
	if os.Getenv("CI") == "true" || os.Getenv("REQUIRE_TONGSUO_LIVE") == "1" {
		t.Fatalf("Tongsuo binary missing in CI/required mode")
	}
	t.Skip("Tongsuo CLI binary not installed locally")
	return "", ""
}

func TestHostAudit_LiveTongsuoGMTargetsPolicyAndRedaction(t *testing.T) {
	tsBin, tsLib := locateTongsuoForProbeTest(t)
	pkiDir := filepath.Join(t.TempDir(), "secret-tenant-ca-dir")
	if err := os.MkdirAll(pkiDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runTS := func(args ...string) {
		t.Helper()
		c := exec.Command(tsBin, args...)
		c.Env = append(os.Environ(), "LC_ALL=C", "LD_LIBRARY_PATH="+tsLib)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("tongsuo %v failed: %v\n%s", args, err, string(out))
		}
	}

	caKey := filepath.Join(pkiDir, "ca.key")
	caCert := filepath.Join(pkiDir, "corp-secret-sm2-ca.pem")
	signKey := filepath.Join(pkiDir, "sign.key")
	signCSR := filepath.Join(pkiDir, "sign.csr")
	signCert := filepath.Join(pkiDir, "sign.crt")
	encKey := filepath.Join(pkiDir, "enc.key")
	encCSR := filepath.Join(pkiDir, "enc.csr")
	encCert := filepath.Join(pkiDir, "enc.crt")

	signExt := filepath.Join(pkiDir, "sign.ext")
	encExt := filepath.Join(pkiDir, "enc.ext")
	_ = os.WriteFile(signExt, []byte("basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:gm-secret.corp.local,IP:127.0.0.1\n"), 0o600)
	_ = os.WriteFile(encExt, []byte("basicConstraints=CA:FALSE\nkeyUsage=critical,keyEncipherment,dataEncipherment,keyAgreement\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:gm-secret.corp.local,IP:127.0.0.1\n"), 0o600)

	runTS("ecparam", "-name", "SM2", "-genkey", "-noout", "-out", caKey)
	runTS("req", "-new", "-x509", "-sm3", "-key", caKey, "-subj", "/CN=Secret Corp Internal SM2 CA", "-days", "7", "-out", caCert)
	runTS("ecparam", "-name", "SM2", "-genkey", "-noout", "-out", signKey)
	runTS("req", "-new", "-sm3", "-key", signKey, "-subj", "/CN=gm-secret.corp.local/O=SecretBank", "-out", signCSR)
	runTS("x509", "-req", "-sm3", "-in", signCSR, "-CA", caCert, "-CAkey", caKey, "-CAcreateserial", "-days", "7", "-extfile", signExt, "-out", signCert)
	runTS("ecparam", "-name", "SM2", "-genkey", "-noout", "-out", encKey)
	runTS("req", "-new", "-sm3", "-key", encKey, "-subj", "/CN=gm-secret.corp.local/O=SecretBankEnc", "-out", encCSR)
	runTS("x509", "-req", "-sm3", "-in", encCSR, "-CA", caCert, "-CAkey", caKey, "-CAcreateserial", "-days", "7", "-extfile", encExt, "-out", encCert)

	freePort := func() int {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		p := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		return p
	}
	startServer := func(port int, args ...string) {
		full := append([]string{"s_server", "-accept", fmt.Sprintf("127.0.0.1:%d", port), "-www"}, args...)
		cmd := exec.Command(tsBin, full...)
		cmd.Env = append(os.Environ(), "LC_ALL=C", "LD_LIBRARY_PATH="+tsLib)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
				_, _ = cmd.Process.Wait()
			}
		})
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 150*time.Millisecond); err == nil {
				_ = c.Close()
				return
			}
			time.Sleep(40 * time.Millisecond)
		}
		t.Fatalf("s_server did not start on port %d", port)
	}

	tlcpPort := freePort()
	pqcPort := freePort()
	startServer(tlcpPort, "-enable_ntls", "-sign_cert", signCert, "-sign_key", signKey, "-enc_cert", encCert, "-enc_key", encKey)
	startServer(pqcPort, "-tls1_3", "-cert", signCert, "-key", signKey, "-ciphersuites", "TLS_SM4_GCM_SM3", "-groups", "curveSM2MLKEM768")

	outDir := filepath.Join(t.TempDir(), "audit-out")
	rep, err := RunHostAudit(ProbeOptions{
		OutDir:     outDir,
		NoExec:     true,
		RedactFull: true,
		Policy:     "nist-ir-8547",
		GMCAFile:   caCert,
		Targets: []string{
			fmt.Sprintf("tlcp://127.0.0.1:%d?sni=gm-secret.corp.local", tlcpPort),
			fmt.Sprintf("gm-tls13://127.0.0.1:%d?sni=gm-secret.corp.local&mode=sm2-pqc", pqcPort),
		},
	})
	if err != nil {
		t.Fatalf("RunHostAudit failed: %v", err)
	}

	var foundTLCP, foundSM2PQC *AuditFinding
	for i := range rep.Findings {
		f := &rep.Findings[i]
		if strings.HasPrefix(f.ID, "live-tlcp-") {
			foundTLCP = f
		}
		if strings.HasPrefix(f.ID, "live-gm-tls13-sm2-pqc-") {
			foundSM2PQC = f
		}
	}
	if foundTLCP == nil || foundSM2PQC == nil {
		t.Fatalf("missing expected GM findings (tlcp=%v, sm2pqc=%v)", foundTLCP != nil, foundSM2PQC != nil)
	}
	if foundTLCP.EvidenceState != "classical_only" || foundTLCP.EvidenceKind != "negotiated" || foundTLCP.CertVerifyStatus != "verified" || foundTLCP.Chrome2027Status != "unknown" {
		t.Fatalf("unexpected TLCP finding: %+v", foundTLCP)
	}
	if foundSM2PQC.EvidenceState != "observed_live" || foundSM2PQC.EvidenceKind != "negotiated" || foundSM2PQC.CertVerifyStatus != "verified" || foundSM2PQC.Chrome2027Status != "unknown" {
		t.Fatalf("unexpected SM2+PQC finding: %+v", foundSM2PQC)
	}
	// Codex P1-6: curveSM2MLKEM768 MUST NOT be falsely marked NIST IR 8547 compliant!
	if foundSM2PQC.EvidenceModel == nil || foundSM2PQC.EvidenceModel.PolicyResult != "unknown" {
		t.Fatalf("curveSM2MLKEM768 MUST evaluate as policyResult=unknown under nist-ir-8547, got %+v", foundSM2PQC.EvidenceModel)
	}

	// Codex P1-7 & P1-8: Verify zero leakage of CA path, SNI, or cert subjects across ALL artifacts
	for _, fn := range []string{"report.json", "cbom.cyclonedx.json", "report.md", "report.html"} {
		raw, err := os.ReadFile(filepath.Join(outDir, fn))
		if err != nil {
			t.Fatalf("failed reading %s: %v", fn, err)
		}
		s := string(raw)
		for _, secret := range []string{"secret-tenant-ca-dir", "corp-secret-sm2-ca.pem", "gm-secret.corp.local", "SecretBank", "Secret Corp Internal SM2 CA"} {
			if strings.Contains(s, secret) {
				t.Fatalf("REDACTION LEAK in %s: found %q", fn, secret)
			}
		}
	}

	// v2.12.0 Cross-verification: pure-Go ASN.1 SM2 dual-cert parser against REAL Tongsuo-generated SM2 certs
	dcRes, dcErr := tlcp.CheckDualCertFiles(signCert, encCert, caCert)
	if dcErr != nil {
		t.Fatalf("CheckDualCertFiles on real Tongsuo SM2 certs failed: %v", dcErr)
	}
	if !dcRes.StructureValid || !dcRes.RoleCompatible || dcRes.ChainNameMatch != "matched" || dcRes.CryptographicallyVerified {
		t.Fatalf("unexpected real SM2 dual-cert result: %+v", dcRes)
	}
	if !dcRes.SignCert.SM2PointValid || !dcRes.EncCert.SM2PointValid {
		t.Fatalf("expected valid SM2 curve points on real Tongsuo certs: sign=%+v enc=%+v", dcRes.SignCert, dcRes.EncCert)
	}
	// Negative: duplicate signCert reused as encCert MUST fail
	badRes, badErr := tlcp.CheckDualCertFiles(signCert, signCert, caCert)
	if badErr != nil || badRes.RoleCompatible {
		t.Fatalf("duplicate real SM2 cert must fail roleCompatible, got err=%v res=%+v", badErr, badRes)
	}

	// v2.12.0 End-to-End MiPing policy (gmt-tlcp) + dual-cert + redaction
	rfcPort := freePort()
	startServer(rfcPort, "-tls1_3", "-cert", signCert, "-key", signKey, "-ciphersuites", "TLS_SM4_GCM_SM3", "-groups", "curveSM2")

	mpOut := filepath.Join(t.TempDir(), "miping-out")
	mpRep, err := RunHostAudit(ProbeOptions{
		OutDir:         mpOut,
		NoExec:         true,
		RedactFull:     true,
		Policy:         "gmt-tlcp",
		GMCAFile:       caCert,
		GMSignCertFile: signCert,
		GMEncCertFile:  encCert,
		Targets: []string{
			fmt.Sprintf("tlcp://127.0.0.1:%d?sni=gm-secret.corp.local&verify=strict", tlcpPort),
			fmt.Sprintf("gm-tls13://127.0.0.1:%d?sni=gm-secret.corp.local&mode=rfc8998&verify=strict", rfcPort),
		},
	})
	if err != nil {
		t.Fatalf("RunHostAudit(gmt-tlcp) failed: %v", err)
	}
	if mpRep.MiPing == nil || len(mpRep.MiPing.Controls) != 5 {
		t.Fatalf("expected 5 MiPing controls, got %+v", mpRep.MiPing)
	}
	if mpRep.MiPing.Controls[0].ControlID != "NET-01" || mpRep.MiPing.Controls[0].Status != "evidence_partial" {
		t.Fatalf("NET-01 must be evidence_partial (server-only verify), got %+v", mpRep.MiPing.Controls[0])
	}
	if mpRep.MiPing.Controls[4].ControlID != "DEV-01" || mpRep.MiPing.Controls[4].Status != "manual_review_required" {
		t.Fatalf("DEV-01 must stay manual_review_required, got %+v", mpRep.MiPing.Controls[4])
	}
	byID := map[string]*AuditFinding{}
	for i := range mpRep.Findings {
		byID[mpRep.Findings[i].ID] = &mpRep.Findings[i]
	}
	if f := byID["gm-dual-cert-static"]; f == nil || f.EvidenceModel == nil || f.EvidenceModel.PolicyResult != "unknown" {
		t.Fatalf("static unverified PEM check MUST stay policyResult=unknown under gmt-tlcp, got %+v", f)
	}
	for _, f := range mpRep.Findings {
		if strings.HasPrefix(f.ID, "live-tlcp-") || strings.HasPrefix(f.ID, "live-gm-tls13-rfc8998-") {
			if f.EvidenceModel == nil || f.EvidenceModel.PolicyResult != "compliant" {
				t.Fatalf("expected verified GM live endpoint %s compliant under gmt-tlcp, got %+v", f.ID, f.EvidenceModel)
			}
			if !strings.Contains(f.EvidenceDetail, "cgo-tongsuo-ntls") && !strings.Contains(f.Method, "Tongsuo") {
				t.Fatalf("expected real Tongsuo CGO adapter evidence on %s, got detail=%q method=%q", f.ID, f.EvidenceDetail, f.Method)
			}
		}
	}
	// Verify zero canary leak on MiPing report artifacts
	for _, fn := range []string{"report.json", "cbom.cyclonedx.json", "report.sarif.json", "report.md", "report.html"} {
		raw, err := os.ReadFile(filepath.Join(mpOut, fn))
		if err != nil {
			t.Fatalf("failed reading %s: %v", fn, err)
		}
		s := string(raw)
		for _, secret := range []string{"secret-tenant-ca-dir", "corp-secret-sm2-ca.pem", "gm-secret.corp.local", "SecretBank", "Secret Corp Internal SM2 CA"} {
			if strings.Contains(s, secret) {
				t.Fatalf("REDACTION LEAK in %s: found %q", fn, secret)
			}
		}
	}

	// v2.12.0 Dual policy (gmt-pqc-dual): SM2+ML-KEM compliant, classical TLCP unknown
	dualRep, err := RunHostAudit(ProbeOptions{
		NoExec:   true,
		Policy:   "gmt-pqc-dual",
		GMCAFile: caCert,
		Targets: []string{
			fmt.Sprintf("tlcp://127.0.0.1:%d?sni=gm-secret.corp.local&verify=strict", tlcpPort),
			fmt.Sprintf("gm-tls13://127.0.0.1:%d?sni=gm-secret.corp.local&mode=sm2-pqc&verify=strict", pqcPort),
		},
	})
	if err != nil {
		t.Fatalf("RunHostAudit(gmt-pqc-dual) failed: %v", err)
	}
	for _, f := range dualRep.Findings {
		if strings.HasPrefix(f.ID, "live-tlcp-") && f.EvidenceModel.PolicyResult != "unknown" {
			t.Fatalf("classical TLCP must be unknown under gmt-pqc-dual, got %q", f.EvidenceModel.PolicyResult)
		}
		if strings.HasPrefix(f.ID, "live-gm-tls13-sm2-pqc-") && f.EvidenceModel.PolicyResult != "compliant" {
			t.Fatalf("verified SM2+ML-KEM must be compliant under gmt-pqc-dual, got %q", f.EvidenceModel.PolicyResult)
		}
	}
}
