//go:build cgo && tongsuo

package tlcp

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type tongsuoEnv struct {
	binPath string
	libDir  string
}

// locateTongsuoEnv finds the Tongsuo 8.5.0 openssl CLI. In CI (CI=true or REQUIRE_TONGSUO_LIVE=1),
// absence is a HARD FAILURE so regressions can never silently skip live handshakes (Codex P2-14).
func locateTongsuoEnv(t *testing.T) tongsuoEnv {
	t.Helper()
	candidates := []string{
		os.Getenv("TONGSUO_BIN"),
	}
	if prefix := os.Getenv("TONGSUO_PREFIX"); prefix != "" {
		candidates = append(candidates, filepath.Join(prefix, "bin", "openssl"))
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
			return tongsuoEnv{binPath: c, libDir: libDir}
		}
	}

	if os.Getenv("CI") == "true" || os.Getenv("REQUIRE_TONGSUO_LIVE") == "1" {
		t.Fatalf("Tongsuo binary not found in CI/required mode (checked TONGSUO_BIN, TONGSUO_PREFIX, /opt/tongsuo/bin/openssl)")
	}
	t.Skip("Tongsuo CLI binary not installed locally; set TONGSUO_PREFIX or run inside Dockerfile.tongsuo")
	return tongsuoEnv{}
}

func (e tongsuoEnv) cmd(args ...string) *exec.Cmd {
	c := exec.Command(e.binPath, args...)
	c.Env = append(os.Environ(), "LC_ALL=C", "LD_LIBRARY_PATH="+e.libDir)
	return c
}

func (e tongsuoEnv) mustRun(t *testing.T, args ...string) {
	t.Helper()
	out, err := e.cmd(args...).CombinedOutput()
	if err != nil {
		t.Fatalf("tongsuo %v failed: %v\n%s", args, err, string(out))
	}
}

func pickFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

type syncBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func startTongsuoServer(t *testing.T, env tongsuoEnv, port int, args ...string) {
	t.Helper()
	fullArgs := append([]string{"s_server", "-accept", fmt.Sprintf("127.0.0.1:%d", port), "-www"}, args...)
	cmd := env.cmd(fullArgs...)
	var stderr syncBuffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed starting tongsuo s_server: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	})

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatalf("tongsuo s_server did not listen on %s in time; stderr:\n%s", addr, stderr.String())
}

type gmTestPKI struct {
	dir string

	caCert        string
	caKey         string
	untrustedCert string
	untrustedKey  string

	signCert            string
	signKey             string
	encCert             string
	encKey              string
	encUntrustedCert    string
	encUntrustedKey     string
	encWrongHostCert    string
	encWrongHostKey     string
	encAbsentKUCert     string
	encAbsentKUKey      string
	signUntrustedCert   string
	signUntrustedKey    string
	singleSM2Cert       string
	singleSM2Key        string

	ecCACert string
	ecCert   string
	ecKey    string
}

func generateGMTestPKI(t *testing.T, env tongsuoEnv) gmTestPKI {
	t.Helper()
	dir := t.TempDir()
	p := gmTestPKI{
		dir:              dir,
		caCert:           filepath.Join(dir, "ca.crt"),
		caKey:            filepath.Join(dir, "ca.key"),
		untrustedCert:    filepath.Join(dir, "untrusted-ca.crt"),
		untrustedKey:     filepath.Join(dir, "untrusted-ca.key"),
		signCert:         filepath.Join(dir, "sign.crt"),
		signKey:          filepath.Join(dir, "sign.key"),
		encCert:          filepath.Join(dir, "enc.crt"),
		encKey:           filepath.Join(dir, "enc.key"),
		encUntrustedCert: filepath.Join(dir, "enc-untrusted.crt"),
		encUntrustedKey:  filepath.Join(dir, "enc-untrusted.key"),
		encWrongHostCert:  filepath.Join(dir, "enc-wronghost.crt"),
		encWrongHostKey:   filepath.Join(dir, "enc-wronghost.key"),
		encAbsentKUCert:   filepath.Join(dir, "enc-absentku.crt"),
		encAbsentKUKey:    filepath.Join(dir, "enc-absentku.key"),
		signUntrustedCert: filepath.Join(dir, "sign-untrusted.crt"),
		signUntrustedKey:  filepath.Join(dir, "sign-untrusted.key"),
		singleSM2Cert:     filepath.Join(dir, "sm2-leaf.crt"),
		singleSM2Key:     filepath.Join(dir, "sm2-leaf.key"),
		ecCACert:         filepath.Join(dir, "ec-ca.crt"),
		ecCert:           filepath.Join(dir, "ec-leaf.crt"),
		ecKey:            filepath.Join(dir, "ec-leaf.key"),
	}

	writeExt := func(name, body string) string {
		ep := filepath.Join(dir, name)
		if err := os.WriteFile(ep, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return ep
	}
	caExt := writeExt("ca.ext", "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n")
	signExt := writeExt("sign.ext", "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,nonRepudiation\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:gm.test.local,IP:127.0.0.1\n")
	encExt := writeExt("enc.ext", "basicConstraints=CA:FALSE\nkeyUsage=critical,keyEncipherment,dataEncipherment,keyAgreement\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:gm.test.local,IP:127.0.0.1\n")
	encWrongHostExt := writeExt("enc-wronghost.ext", "basicConstraints=CA:FALSE\nkeyUsage=critical,keyEncipherment,dataEncipherment,keyAgreement\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:other-host.test.local,IP:127.0.0.2\n")
	// Absent keyUsage extension: Tongsuo s_server loads it (X509_get_key_usage==UINT32_MAX),
	// whereas Tongsuo 8.5.0 NTLS client strict keyUsage check rejects it (Codex P1-5).
	encAbsentKUExt := writeExt("enc-absentku.ext", "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:gm.test.local,IP:127.0.0.1\n")

	// Trusted SM2 Root CA
	env.mustRun(t, "ecparam", "-name", "SM2", "-genkey", "-noout", "-out", p.caKey)
	env.mustRun(t, "req", "-new", "-x509", "-sm3", "-key", p.caKey, "-subj", "/CN=UpdateTLS Trusted SM2 CA", "-days", "7", "-out", p.caCert)

	// Untrusted SM2 Root CA (for asymmetric P0-1 failure test)
	env.mustRun(t, "ecparam", "-name", "SM2", "-genkey", "-noout", "-out", p.untrustedKey)
	env.mustRun(t, "req", "-new", "-x509", "-sm3", "-key", p.untrustedKey, "-subj", "/CN=UpdateTLS Untrusted SM2 CA", "-days", "7", "-out", p.untrustedCert)

	issueSM2 := func(keyOut, certOut, subj, caCrt, caK, ext string) {
		csr := keyOut + ".csr"
		env.mustRun(t, "ecparam", "-name", "SM2", "-genkey", "-noout", "-out", keyOut)
		env.mustRun(t, "req", "-new", "-sm3", "-key", keyOut, "-subj", subj, "-out", csr)
		env.mustRun(t, "x509", "-req", "-sm3", "-in", csr, "-CA", caCrt, "-CAkey", caK, "-CAcreateserial", "-days", "7", "-extfile", ext, "-out", certOut)
	}

	issueSM2(p.signKey, p.signCert, "/CN=gm.test.local", p.caCert, p.caKey, signExt)
	issueSM2(p.encKey, p.encCert, "/CN=gm.test.local", p.caCert, p.caKey, encExt)
	issueSM2(p.encUntrustedKey, p.encUntrustedCert, "/CN=gm.test.local", p.untrustedCert, p.untrustedKey, encExt)
	issueSM2(p.encWrongHostKey, p.encWrongHostCert, "/CN=other-host.test.local", p.caCert, p.caKey, encWrongHostExt)
	issueSM2(p.encAbsentKUKey, p.encAbsentKUCert, "/CN=gm.test.local", p.caCert, p.caKey, encAbsentKUExt)
	issueSM2(p.signUntrustedKey, p.signUntrustedCert, "/CN=gm.test.local", p.untrustedCert, p.untrustedKey, signExt)
	issueSM2(p.singleSM2Key, p.singleSM2Cert, "/CN=gm.test.local", p.caCert, p.caKey, signExt)

	// ECDSA P-256 CA + cert for AES + curveSM2MLKEM768 matrix test
	ecCAKey := filepath.Join(dir, "ec-ca.key")
	ecCSR := filepath.Join(dir, "ec-leaf.csr")
	env.mustRun(t, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", ecCAKey)
	env.mustRun(t, "req", "-new", "-x509", "-sha256", "-key", ecCAKey, "-subj", "/CN=UpdateTLS EC CA", "-days", "7", "-out", p.ecCACert)
	env.mustRun(t, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", p.ecKey)
	env.mustRun(t, "req", "-new", "-sha256", "-key", p.ecKey, "-subj", "/CN=gm.test.local", "-out", ecCSR)
	env.mustRun(t, "x509", "-req", "-sha256", "-in", ecCSR, "-CA", p.ecCACert, "-CAkey", ecCAKey, "-CAcreateserial", "-days", "7", "-extfile", signExt, "-out", p.ecCert)
	_ = caExt
	return p
}

func TestTongsuoLive_TLCPDualCertVerifiedAndWireParity(t *testing.T) {
	env := locateTongsuoEnv(t)
	pki := generateGMTestPKI(t, env)

	if !TongsuoCGOEnabled() || !strings.Contains(TongsuoLibraryVersion(), "Tongsuo 8.5") {
		t.Fatalf("expected Tongsuo 8.5 CGO build, got enabled=%v version=%q", TongsuoCGOEnabled(), TongsuoLibraryVersion())
	}

	port := pickFreePort(t)
	startTongsuoServer(t, env, port,
		"-enable_ntls",
		"-sign_cert", pki.signCert, "-sign_key", pki.signKey,
		"-enc_cert", pki.encCert, "-enc_key", pki.encKey,
	)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Pure-Go wire probe parity against real Tongsuo 8.5.0 NTLS server
	wireObs := ProbeTLCPWire(ctx, "127.0.0.1", "gm.test.local", port)
	if wireObs.Status != "tlcp_server_hello_observed" || wireObs.DualCertCount < 2 {
		t.Fatalf("pure-Go wire probe failed against real Tongsuo server: %+v", wireObs)
	}

	// 2. CGO Tongsuo diagnostic handshake with trusted SM2 CA & DNS SAN
	obs := ProbeWithOptions(ctx, ProbeOptions{
		DialHost:   "127.0.0.1",
		PinnedIP:   netip.MustParseAddr("127.0.0.1"),
		ServerName: "gm.test.local",
		Port:       port,
		Mode:       ModeTLCP,
		CAFile:     pki.caCert,
	})
	if obs.Status != "tlcp_full_handshake_verified" || !obs.CertVerified {
		t.Fatalf("expected tlcp_full_handshake_verified, got %+v", obs)
	}
	if obs.SignCert == nil || obs.EncCert == nil {
		t.Fatalf("expected both SignCert and EncCert populated: %+v", obs)
	}
	if obs.SignCert.PublicKeyAlg != "SM2" || obs.EncCert.PublicKeyAlg != "SM2" {
		t.Fatalf("expected SM2 public keys on both certs, got sign=%s enc=%s", obs.SignCert.PublicKeyAlg, obs.EncCert.PublicKeyAlg)
	}
	if !obs.SignCert.Verified || !obs.EncCert.Verified || !obs.SignCert.KeyUsageValid || !obs.EncCert.KeyUsageValid {
		t.Fatalf("expected both certs independently verified with valid KeyUsage: sign=%+v enc=%+v", obs.SignCert, obs.EncCert)
	}

	// 3. IP SAN verification (no IP literal sent as SNI)
	ipObs := ProbeWithOptions(ctx, ProbeOptions{
		DialHost:   "127.0.0.1",
		PinnedIP:   netip.MustParseAddr("127.0.0.1"),
		ServerName: "",
		VerifyName: "127.0.0.1",
		Port:       port,
		Mode:       ModeTLCP,
		CAFile:     pki.caCert,
		StrictVerify: true,
	})
	if ipObs.Status != "tlcp_full_handshake_verified" || !ipObs.CertVerified {
		t.Fatalf("expected IP SAN strict verification to succeed, got %+v", ipObs)
	}
}

func TestTongsuoLive_TLCPAsymmetricDualCertFailures_P0(t *testing.T) {
	env := locateTongsuoEnv(t)
	pki := generateGMTestPKI(t, env)

	// Subtest A (Codex P0-1): Valid Sign Cert + UNTRUSTED Enc Cert MUST NOT be reported verified!
	t.Run("ValidSign_UntrustedEnc_MustFail", func(t *testing.T) {
		port := pickFreePort(t)
		startTongsuoServer(t, env, port,
			"-enable_ntls",
			"-sign_cert", pki.signCert, "-sign_key", pki.signKey,
			"-enc_cert", pki.encUntrustedCert, "-enc_key", pki.encUntrustedKey,
		)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		obs := ProbeWithOptions(ctx, ProbeOptions{
			DialHost:   "127.0.0.1",
			PinnedIP:   netip.MustParseAddr("127.0.0.1"),
			ServerName: "gm.test.local",
			Port:       port,
			Mode:       ModeTLCP,
			CAFile:     pki.caCert,
		})
		if obs.Status != "tlcp_handshake_unverified_cert" || obs.CertVerified {
			t.Fatalf("P0-1 VIOLATION: valid sign + untrusted enc MUST fail verification, got %+v", obs)
		}
		if obs.SignCert == nil || !obs.SignCert.Verified {
			t.Fatalf("expected sign cert to verify independently, got %+v", obs.SignCert)
		}
		if obs.EncCert == nil || obs.EncCert.Verified {
			t.Fatalf("expected enc cert to FAIL independent verification, got %+v", obs.EncCert)
		}
		// Strict mode must ALSO reject asymmetric untrusted enc cert (Codex P2-8)
		strictObs := ProbeWithOptions(ctx, ProbeOptions{
			DialHost:     "127.0.0.1",
			PinnedIP:     netip.MustParseAddr("127.0.0.1"),
			ServerName:   "gm.test.local",
			Port:         port,
			Mode:         ModeTLCP,
			CAFile:       pki.caCert,
			StrictVerify: true,
		})
		if strictObs.CertVerified || strictObs.Status == "tlcp_full_handshake_verified" {
			t.Fatalf("strict mode MUST reject valid sign + untrusted enc cert, got %+v", strictObs)
		}
	})

	// Subtest B (Codex P0-1): Valid Sign Cert + WRONG-HOST Enc Cert MUST fail verification!
	t.Run("ValidSign_WrongHostEnc_MustFail", func(t *testing.T) {
		port := pickFreePort(t)
		startTongsuoServer(t, env, port,
			"-enable_ntls",
			"-sign_cert", pki.signCert, "-sign_key", pki.signKey,
			"-enc_cert", pki.encWrongHostCert, "-enc_key", pki.encWrongHostKey,
		)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		obs := ProbeWithOptions(ctx, ProbeOptions{
			DialHost:   "127.0.0.1",
			PinnedIP:   netip.MustParseAddr("127.0.0.1"),
			ServerName: "gm.test.local",
			Port:       port,
			Mode:       ModeTLCP,
			CAFile:     pki.caCert,
		})
		if obs.Status != "tlcp_handshake_unverified_cert" || obs.CertVerified {
			t.Fatalf("P0-1 VIOLATION: valid sign + wrong-host enc MUST fail verification, got %+v", obs)
		}
		if obs.SignCert == nil || !obs.SignCert.Verified || obs.EncCert == nil || obs.EncCert.Verified {
			t.Fatalf("expected sign=verified enc=unverified, got sign=%+v enc=%+v", obs.SignCert, obs.EncCert)
		}
	})

	// Subtest A2 (Codex P0-1 mirror): UNTRUSTED Sign Cert + Valid Enc Cert MUST ALSO fail verification!
	t.Run("UntrustedSign_ValidEnc_MustFail", func(t *testing.T) {
		port := pickFreePort(t)
		startTongsuoServer(t, env, port,
			"-enable_ntls",
			"-sign_cert", pki.signUntrustedCert, "-sign_key", pki.signUntrustedKey,
			"-enc_cert", pki.encCert, "-enc_key", pki.encKey,
		)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		obs := ProbeWithOptions(ctx, ProbeOptions{
			DialHost:   "127.0.0.1",
			PinnedIP:   netip.MustParseAddr("127.0.0.1"),
			ServerName: "gm.test.local",
			Port:       port,
			Mode:       ModeTLCP,
			CAFile:     pki.caCert,
		})
		if obs.Status != "tlcp_handshake_unverified_cert" || obs.CertVerified {
			t.Fatalf("P0-1 VIOLATION: untrusted sign + valid enc MUST fail verification, got %+v", obs)
		}
		if obs.SignCert == nil || obs.SignCert.Verified {
			t.Fatalf("expected sign cert to FAIL independent verification, got %+v", obs.SignCert)
		}
		if obs.EncCert == nil || !obs.EncCert.Verified {
			t.Fatalf("expected enc cert to verify independently, got %+v", obs.EncCert)
		}
	})

	// Subtest C (Codex P1-5): Valid Sign Cert + Absent KeyUsage Enc Cert:
	// Diagnostic mode observes cipher/certs & reports enc KeyUsageValid=false; strict mode aborts handshake!
	t.Run("ValidSign_AbsentKeyUsageEnc_DiagnosticVsStrict", func(t *testing.T) {
		port := pickFreePort(t)
		startTongsuoServer(t, env, port,
			"-enable_ntls", "-disable_ntls_cert_key_usage_check",
			"-sign_cert", pki.signCert, "-sign_key", pki.signKey,
			"-enc_cert", pki.encAbsentKUCert, "-enc_key", pki.encAbsentKUKey,
		)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		diagObs := ProbeWithOptions(ctx, ProbeOptions{
			DialHost:     "127.0.0.1",
			PinnedIP:     netip.MustParseAddr("127.0.0.1"),
			ServerName:   "gm.test.local",
			Port:         port,
			Mode:         ModeTLCP,
			CAFile:       pki.caCert,
			StrictVerify: false,
		})
		if diagObs.Status != "tlcp_handshake_unverified_cert" || diagObs.CertVerified {
			t.Fatalf("diagnostic mode must observe wrong-KU enc cert as unverified, got %+v", diagObs)
		}
		if diagObs.EncCert == nil || diagObs.EncCert.KeyUsageValid {
			t.Fatalf("expected EncCert.KeyUsageValid=false, got %+v", diagObs.EncCert)
		}

		strictObs := ProbeWithOptions(ctx, ProbeOptions{
			DialHost:     "127.0.0.1",
			PinnedIP:     netip.MustParseAddr("127.0.0.1"),
			ServerName:   "gm.test.local",
			Port:         port,
			Mode:         ModeTLCP,
			CAFile:       pki.caCert,
			StrictVerify: true,
		})
		if strictObs.CertVerified || strictObs.Status == "tlcp_full_handshake_verified" {
			t.Fatalf("strict mode MUST reject wrong-KU enc cert during handshake, got %+v", strictObs)
		}
	})

	// Subtest D: Missing CA or Wrong DNS SNI on valid dual-cert server
	t.Run("MissingCA_And_WrongSNI", func(t *testing.T) {
		port := pickFreePort(t)
		startTongsuoServer(t, env, port,
			"-enable_ntls",
			"-sign_cert", pki.signCert, "-sign_key", pki.signKey,
			"-enc_cert", pki.encCert, "-enc_key", pki.encKey,
		)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		noCA := ProbeWithOptions(ctx, ProbeOptions{
			DialHost:   "127.0.0.1",
			PinnedIP:   netip.MustParseAddr("127.0.0.1"),
			ServerName: "gm.test.local",
			Port:       port,
			Mode:       ModeTLCP,
		})
		if noCA.Status != "tlcp_handshake_unverified_cert" || noCA.CertVerified {
			t.Fatalf("expected unverified cert without private CA, got %+v", noCA)
		}

		wrongSNI := ProbeWithOptions(ctx, ProbeOptions{
			DialHost:   "127.0.0.1",
			PinnedIP:   netip.MustParseAddr("127.0.0.1"),
			ServerName: "wrong.test.local",
			Port:       port,
			Mode:       ModeTLCP,
			CAFile:     pki.caCert,
		})
		if wrongSNI.Status != "tlcp_handshake_unverified_cert" || wrongSNI.CertVerified {
			t.Fatalf("expected unverified cert on hostname mismatch, got %+v", wrongSNI)
		}
	})
}

func TestTongsuoLive_RFC8998AndSM2PQCMatrix_P1(t *testing.T) {
	env := locateTongsuoEnv(t)
	pki := generateGMTestPKI(t, env)

	// Matrix A: Strict RFC 8998 (TLS_SM4_GCM_SM3 + curveSM2 + SM2 cert)
	t.Run("RFC8998_Strict_SM4_CurveSM2", func(t *testing.T) {
		port := pickFreePort(t)
		startTongsuoServer(t, env, port,
			"-tls1_3", "-enable_sm_tls13_strict",
			"-cert", pki.singleSM2Cert, "-key", pki.singleSM2Key,
			"-ciphersuites", "TLS_SM4_GCM_SM3",
			"-groups", "curveSM2",
		)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		obs := ProbeWithOptions(ctx, ProbeOptions{
			DialHost:   "127.0.0.1",
			PinnedIP:   netip.MustParseAddr("127.0.0.1"),
			ServerName: "gm.test.local",
			Port:       port,
			Mode:       ModeRFC8998,
			CAFile:     pki.caCert,
		})
		if obs.Status != "rfc8998_handshake_verified" || !obs.CertVerified {
			t.Fatalf("expected rfc8998_handshake_verified, got %+v", obs)
		}
		if obs.CipherSuite != "TLS_SM4_GCM_SM3" || obs.NegotiatedGroup != "curveSM2" || obs.PeerSignatureAlg != "sm2sig_sm3" {
			t.Fatalf("unexpected RFC 8998 params: cipher=%s group=%s sig=%s", obs.CipherSuite, obs.NegotiatedGroup, obs.PeerSignatureAlg)
		}

		// Negative check: RFC 8998 strict server MUST reject curveSM2MLKEM768
		neg := ProbeWithOptions(ctx, ProbeOptions{
			DialHost:   "127.0.0.1",
			PinnedIP:   netip.MustParseAddr("127.0.0.1"),
			ServerName: "gm.test.local",
			Port:       port,
			Mode:       ModeSM2PQC,
			CAFile:     pki.caCert,
		})
		if neg.Status != "not_sm2_pqc" || neg.IsHybridPQC {
			t.Fatalf("strict RFC 8998 server must reject curveSM2MLKEM768, got %+v", neg)
		}

		// Negative check: TLCP probe against TLS 1.3 server must return not_tlcp
		notTLCP := ProbeWithOptions(ctx, ProbeOptions{
			DialHost:   "127.0.0.1",
			PinnedIP:   netip.MustParseAddr("127.0.0.1"),
			ServerName: "gm.test.local",
			Port:       port,
			Mode:       ModeTLCP,
			CAFile:     pki.caCert,
		})
		if notTLCP.Status != "not_tlcp" {
			t.Fatalf("expected not_tlcp against TLS 1.3 server, got %+v", notTLCP)
		}
	})

	// Matrix B (Codex P1-4): Pinned TLS_SM4_GCM_SM3 + curveSM2MLKEM768 + SM2 cert (non-strict Tongsuo hybrid)
	t.Run("SM4_CurveSM2MLKEM768_SM2Cert_Pinned", func(t *testing.T) {
		port := pickFreePort(t)
		startTongsuoServer(t, env, port,
			"-tls1_3",
			"-cert", pki.singleSM2Cert, "-key", pki.singleSM2Key,
			"-ciphersuites", "TLS_SM4_GCM_SM3",
			"-groups", "curveSM2MLKEM768",
		)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		obs := ProbeWithOptions(ctx, ProbeOptions{
			DialHost:     "127.0.0.1",
			PinnedIP:     netip.MustParseAddr("127.0.0.1"),
			ServerName:   "gm.test.local",
			Port:         port,
			Mode:         ModeSM2PQC,
			CAFile:       pki.caCert,
			CipherSuites: "TLS_SM4_GCM_SM3",
		})
		if obs.Status != "sm2_pqc_handshake_verified" || !obs.CertVerified || !obs.IsHybridPQC {
			t.Fatalf("expected sm2_pqc_handshake_verified with SM4+curveSM2MLKEM768, got %+v", obs)
		}
		if obs.CipherSuite != "TLS_SM4_GCM_SM3" || obs.NegotiatedGroup != "curveSM2MLKEM768" || obs.PeerSignatureAlg != "sm2sig_sm3" {
			t.Fatalf("pinned SM4+curveSM2MLKEM768 mismatch: cipher=%s group=%s sig=%s", obs.CipherSuite, obs.NegotiatedGroup, obs.PeerSignatureAlg)
		}
	})

	// Matrix C (Codex P1-4): Pinned TLS_AES_256_GCM_SHA384 + curveSM2MLKEM768 + ECDSA cert
	t.Run("AES256_CurveSM2MLKEM768_ECDSACert_Pinned", func(t *testing.T) {
		port := pickFreePort(t)
		startTongsuoServer(t, env, port,
			"-tls1_3",
			"-cert", pki.ecCert, "-key", pki.ecKey,
			"-ciphersuites", "TLS_AES_256_GCM_SHA384",
			"-groups", "curveSM2MLKEM768",
		)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		obs := ProbeWithOptions(ctx, ProbeOptions{
			DialHost:     "127.0.0.1",
			PinnedIP:     netip.MustParseAddr("127.0.0.1"),
			ServerName:   "gm.test.local",
			Port:         port,
			Mode:         ModeSM2PQC,
			CAFile:       pki.ecCACert,
			CipherSuites: "TLS_AES_256_GCM_SHA384",
		})
		if obs.Status != "sm2_pqc_handshake_verified" || !obs.CertVerified || !obs.IsHybridPQC {
			t.Fatalf("expected sm2_pqc_handshake_verified with AES256+curveSM2MLKEM768, got %+v", obs)
		}
		if obs.CipherSuite != "TLS_AES_256_GCM_SHA384" || obs.NegotiatedGroup != "curveSM2MLKEM768" {
			t.Fatalf("pinned AES256+curveSM2MLKEM768 mismatch: cipher=%s group=%s", obs.CipherSuite, obs.NegotiatedGroup)
		}
	})
}

func TestTongsuoLive_AbsoluteDeadlineSlowDripAndCancel_P1(t *testing.T) {
	// Subtest A: Silent blackhole peer bounded by absolute deadline
	t.Run("SilentPeer_AbsoluteDeadline", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			time.Sleep(5 * time.Second)
		}()

		port := ln.Addr().(*net.TCPAddr).Port
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		defer cancel()
		start := time.Now()
		obs := ProbeWithOptions(ctx, ProbeOptions{
			DialHost: "127.0.0.1",
			PinnedIP: netip.MustParseAddr("127.0.0.1"),
			Port:     port,
			Mode:     ModeTLCP,
		})
		elapsed := time.Since(start)
		if obs.Status != "probe_failed" || elapsed > 1500*time.Millisecond {
			t.Fatalf("silent peer must fail within absolute deadline (elapsed=%v), got %+v", elapsed, obs)
		}
	})

	// Subtest B: Slow-drip peer sending 1 byte of TLS record header every 120ms MUST NOT reset deadline (Codex P1-2)
	t.Run("SlowDripPeer_AbsoluteDeadline", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			buf := make([]byte, 512)
			_, _ = conn.Read(buf)
			// Valid partial record header dripped 1 byte every 120ms
			drip := []byte{0x16, 0x01, 0x01, 0x00, 0x40, 0x02, 0x00, 0x00, 0x3c}
			for _, b := range drip {
				_, wErr := conn.Write([]byte{b})
				if wErr != nil {
					return
				}
				time.Sleep(120 * time.Millisecond)
			}
		}()

		port := ln.Addr().(*net.TCPAddr).Port
		ctx, cancel := context.WithTimeout(context.Background(), 450*time.Millisecond)
		defer cancel()
		start := time.Now()
		obs := ProbeWithOptions(ctx, ProbeOptions{
			DialHost: "127.0.0.1",
			PinnedIP: netip.MustParseAddr("127.0.0.1"),
			Port:     port,
			Mode:     ModeTLCP,
		})
		elapsed := time.Since(start)
		if obs.Status != "probe_failed" || elapsed > 1200*time.Millisecond {
			t.Fatalf("slow-drip peer escaped absolute deadline (elapsed=%v): %+v", elapsed, obs)
		}
	})

	// Subtest C: Context cancellation without short deadline wakes up C poll() immediately (Codex P1-2)
	t.Run("ContextCancel_WakesPoll", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			time.Sleep(5 * time.Second)
		}()

		port := ln.Addr().(*net.TCPAddr).Port
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(200 * time.Millisecond)
			cancel()
		}()
		start := time.Now()
		obs := ProbeWithOptions(ctx, ProbeOptions{
			DialHost: "127.0.0.1",
			PinnedIP: netip.MustParseAddr("127.0.0.1"),
			Port:     port,
			Mode:     ModeTLCP,
		})
		elapsed := time.Since(start)
		if obs.Status != "probe_failed" || elapsed > 1000*time.Millisecond {
			t.Fatalf("context cancel did not wake C poll promptly (elapsed=%v): %+v", elapsed, obs)
		}
	})
}

func TestTongsuoLive_CABundleCorruptSecondCertAndDuplicate_P1(t *testing.T) {
	env := locateTongsuoEnv(t)
	pki := generateGMTestPKI(t, env)

	port := pickFreePort(t)
	startTongsuoServer(t, env, port,
		"-enable_ntls",
		"-sign_cert", pki.signCert, "-sign_key", pki.signKey,
		"-enc_cert", pki.encCert, "-enc_key", pki.encKey,
	)

	validCA, err := os.ReadFile(pki.caCert)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Valid CA followed by a PEM block with corrupt DER must fail closed in C BIO loader (Codex P1-3)
	corruptDERBundle := append(append([]byte{}, validCA...), []byte("\n-----BEGIN CERTIFICATE-----\nAQIDBAUG\n-----END CERTIFICATE-----\n")...)
	obsBad := ProbeWithOptions(ctx, ProbeOptions{
		DialHost:   "127.0.0.1",
		PinnedIP:   netip.MustParseAddr("127.0.0.1"),
		ServerName: "gm.test.local",
		Port:       port,
		Mode:       ModeTLCP,
		CAPEM:      corruptDERBundle,
	})
	if obsBad.Status != "probe_failed" || obsBad.CertVerified {
		t.Fatalf("CA bundle with valid cert + corrupt second DER MUST fail closed, got %+v", obsBad)
	}

	// 2. Duplicate valid CA certificates in the same bundle must succeed cleanly
	dupBundle := append(append([]byte{}, validCA...), append([]byte("\n"), validCA...)...)
	obsDup := ProbeWithOptions(ctx, ProbeOptions{
		DialHost:   "127.0.0.1",
		PinnedIP:   netip.MustParseAddr("127.0.0.1"),
		ServerName: "gm.test.local",
		Port:       port,
		Mode:       ModeTLCP,
		CAPEM:      dupBundle,
	})
	if obsDup.Status != "tlcp_full_handshake_verified" || !obsDup.CertVerified {
		t.Fatalf("duplicate valid CA bundle should verify cleanly, got %+v", obsDup)
	}
}
