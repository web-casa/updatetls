package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/updatetls/updatetls/engine/pkg/host"
	"github.com/updatetls/updatetls/engine/pkg/probe/chromeroots"
)

func TestIsPublicRoutableSSRFGuard(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "10.0.0.1", "172.16.5.10", "192.168.1.1", "100.64.0.1",
		"169.254.169.254", "0.0.0.0", "192.0.2.1", "198.18.0.1", "224.0.0.1",
		"255.255.255.255", "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1",
		"2001:db8::1", "2002:7f00:1::", "2001:20::1", "3fff::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:10.0.0.5",
	}
	for _, s := range blocked {
		if IsPublicRoutable(netip.MustParseAddr(s)) {
			t.Fatalf("SSRF guard MUST block %s", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "8.8.8.8", "104.16.133.229", "2606:4700:4700::1111"} {
		if !IsPublicRoutable(netip.MustParseAddr(s)) {
			t.Fatalf("expected public IP %s to be allowed", s)
		}
	}
}

func TestSanitizePublicTarget(t *testing.T) {
	if _, _, _, err := SanitizePublicTarget("127.0.0.1"); err == nil {
		t.Fatal("expected raw IP to be rejected")
	}
	if _, _, _, err := SanitizePublicTarget("example.com:22"); err == nil {
		t.Fatal("expected port 22 to be rejected")
	}
	if _, _, _, err := SanitizePublicTarget("metadata.internal"); err == nil {
		t.Fatal("expected .internal suffix to be rejected")
	}
	h, p, k, err := SanitizePublicTarget("HTTPS://Cloudflare.COM/foo?bar=1")
	if err != nil || h != "cloudflare.com" || p != 443 || k != "https" {
		t.Fatalf("unexpected sanitize result: %s %d %s %v", h, p, k, err)
	}
}

func makeTestCert(t *testing.T, cn string, curve elliptic.Curve, isCA bool) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func makeSignedCert(t *testing.T, cn string, dnsNames []string, curve elliptic.Curve, isCA bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              dnsNames,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	signerCert := tmpl
	signerKey := key
	if parent != nil {
		signerCert = parent
		signerKey = parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return parsed, key
}

func TestAnalyzeDERChainChrome2027Fixtures(t *testing.T) {
	now := time.Now()
	// 1. Untrusted private P-256 leaf + P-384 CA against real Chrome Root Store -> MUST be unknown (never falsely safe!)
	leafP256 := makeTestCert(t, "example.com", elliptic.P256(), false)
	caP384 := makeTestCert(t, "Test Intermediate P384", elliptic.P384(), true)
	resUntrusted := AnalyzeDERChain([]*x509.Certificate{leafP256, caP384})
	if resUntrusted.Status != "unknown" || !resUntrusted.LeafIsP256 || len(resUntrusted.AffectedCAs) != 0 {
		t.Fatalf("untrusted chain with P-256 leaf must be unknown (never safe), got: %+v", resUntrusted)
	}

	// 2. Untrusted chain with P-256 CA -> observed_p256_ca
	caP256 := makeTestCert(t, "Test Intermediate P256", elliptic.P256(), true)
	resObserved := AnalyzeDERChain([]*x509.Certificate{leafP256, caP256})
	if resObserved.Status != "observed_p256_ca" || len(resObserved.AffectedCAs) != 1 {
		t.Fatalf("P-256 intermediate CA must trigger observed_p256_ca: %+v", resObserved)
	}

	// 3. Verified safe chain: P-384 Root -> P-384 Intermediate -> P-256 Leaf -> not_affected_verified!
	rootP384, rootP384Key := makeSignedCert(t, "Mock Chrome Root P384", nil, elliptic.P384(), true, nil, nil)
	intP384, intP384Key := makeSignedCert(t, "Mock Intermediate P384", nil, elliptic.P384(), true, rootP384, rootP384Key)
	safeLeaf, _ := makeSignedCert(t, "safe.example.com", []string{"safe.example.com"}, elliptic.P256(), false, intP384, intP384Key)
	pool := x509.NewCertPool()
	pool.AddCert(rootP384)
	resSafe := analyzeChrome2027WithRoots("safe.example.com", []*x509.Certificate{safeLeaf, intP384}, nil, pool, 1, "mock-v1", "2026-12-09", now)
	if resSafe.Status != "not_affected_verified" || resSafe.VerifiedPathCount != 1 || resSafe.SafePathCount != 1 || !resSafe.LeafIsP256 {
		t.Fatalf("verified P-384 chain with P-256 leaf must be not_affected_verified: %+v", resSafe)
	}

	// 4. Verified affected chain: P-384 Root -> P-256 Intermediate -> P-256 Leaf -> affected_all_paths!
	intP256, intP256Key := makeSignedCert(t, "Mock Intermediate P256", nil, elliptic.P256(), true, rootP384, rootP384Key)
	affLeaf, _ := makeSignedCert(t, "aff.example.com", []string{"aff.example.com"}, elliptic.P256(), false, intP256, intP256Key)
	resAff := analyzeChrome2027WithRoots("aff.example.com", []*x509.Certificate{affLeaf, intP256}, nil, pool, 1, "mock-v1", "2026-12-09", now)
	if resAff.Status != "affected_all_paths" || resAff.AffectedPathCount != 1 || len(resAff.AffectedCAs) != 1 {
		t.Fatalf("verified chain with P-256 intermediate must be affected_all_paths: %+v", resAff)
	}

	// 5. Verified chain where ONLY the root anchor (omitted by server!) is P-256 -> caught as affected_all_paths!
	rootP256, rootP256Key := makeSignedCert(t, "Mock Chrome Root P256", nil, elliptic.P256(), true, nil, nil)
	intUnderP256Root, intUnderP256Key := makeSignedCert(t, "Mock Intermediate P384 Under P256 Root", nil, elliptic.P384(), true, rootP256, rootP256Key)
	rootAffLeaf, _ := makeSignedCert(t, "rootaff.example.com", []string{"rootaff.example.com"}, elliptic.P384(), false, intUnderP256Root, intUnderP256Key)
	poolP256 := x509.NewCertPool()
	poolP256.AddCert(rootP256)
	resRootAff := analyzeChrome2027WithRoots("rootaff.example.com", []*x509.Certificate{rootAffLeaf, intUnderP256Root}, nil, poolP256, 1, "mock-v1", "2026-12-09", now)
	if resRootAff.Status != "affected_all_paths" || resRootAff.AffectedPathCount != 1 || len(resRootAff.AffectedCAs) != 1 {
		t.Fatalf("omitted P-256 root anchor MUST be caught via VerifiedChains: %+v", resRootAff)
	}
}

func makeTLSRecord(recType byte, payload []byte) []byte {
	out := make([]byte, 5+len(payload))
	out[0] = recType
	out[1] = 0x03
	out[2] = 0x03
	out[3] = byte(len(payload) >> 8)
	out[4] = byte(len(payload))
	copy(out[5:], payload)
	return out
}

func TestTLSRecordMultiRecordReassemblyAndHRR(t *testing.T) {
	// ClientHello split across 2 TLS records
	chBody := make([]byte, 200)
	chMsg := append([]byte{1, 0, 0, byte(len(chBody))}, chBody...)
	rec1 := makeTLSRecord(22, chMsg[:60])
	rec2 := makeTLSRecord(22, chMsg[60:])

	wp := recordStreamParser{isClientWrite: true}
	wp.feed(rec1)
	wp.feed(rec2)
	if wp.chCount != 1 || wp.firstCHBytes != 204 || wp.chRecordBytes != len(rec1)+len(rec2) {
		t.Fatalf("multi-record ClientHello reassembly failed: %+v", wp)
	}

	// ServerHello with RFC 8446 HRR magic random split across 2 TLS records
	shMsg := make([]byte, 40)
	shMsg[0] = 2 // ServerHello
	shMsg[3] = 36
	shMsg[4] = 0x03
	shMsg[5] = 0x03
	copy(shMsg[6:38], hrrMagicRandom)

	rp := recordStreamParser{isClientWrite: false}
	rp.feed(makeTLSRecord(22, shMsg[:15]))
	rp.feed(makeTLSRecord(22, shMsg[15:]))
	if !rp.hrrObserved || rp.shCount != 1 {
		t.Fatalf("fragmented HRR ServerHello must be detected: %+v", rp)
	}
}

func TestWriteOfflineArtifactsRejectsSymlinks(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(target, []byte("keep-me"), 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "out")
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(outDir, "report.json")); err != nil {
		t.Fatal(err)
	}

	rep := &HostAuditReport{Schema: AuditSchemaVersion, Hostname: "test", OS: "Linux", ScannedAt: time.Now().UTC().Format(time.RFC3339)}
	if err := WriteOfflineArtifacts(rep, outDir); err == nil {
		t.Fatal("expected symlink destination report.json to be rejected")
	}
	after, _ := os.ReadFile(target)
	if string(after) != "keep-me" {
		t.Fatalf("symlink victim was clobbered: %q", string(after))
	}
}

func TestParseProcHexIPv6(t *testing.T) {
	// ::1 in Linux /proc/net/tcp6 little-endian 32-bit words
	loopback, ok := host.ParseProcHexIPv6("00000000000000000000000001000000")
	if !ok || loopback.String() != "::1" {
		t.Fatalf("expected ::1, got %v (%v)", loopback, ok)
	}
	anyAddr, ok := host.ParseProcHexIPv6("00000000000000000000000000000000")
	if !ok || anyAddr.String() != "::" {
		t.Fatalf("expected ::, got %v (%v)", anyAddr, ok)
	}
}

func TestIsTLSGroupRejectionError(t *testing.T) {
	if isTLSGroupRejectionError(context.DeadlineExceeded) {
		t.Fatal("timeout must NOT be classified as TLS group rejection")
	}
	if isTLSGroupRejectionError(io.EOF) || isTLSGroupRejectionError(io.ErrUnexpectedEOF) {
		t.Fatal("bare TCP EOF must NOT be classified as TLS group rejection (Codex P2-3)")
	}
	if isTLSGroupRejectionError(tls.AlertError(80)) {
		t.Fatal("unrelated TLS internal_error alert(80) must NOT be classified as group rejection")
	}
	if isTLSGroupRejectionError(errors.New("dial tcp: i/o timeout")) {
		t.Fatal("network i/o timeout must NOT be classified as TLS group rejection")
	}
	if !isTLSGroupRejectionError(tls.AlertError(40)) {
		t.Fatal("tls.AlertError(40) handshake failure MUST be classified as TLS group rejection")
	}
	if !isTLSGroupRejectionError(errors.New("remote error: tls: handshake failure")) {
		t.Fatal("remote tls handshake failure MUST be classified as TLS group rejection")
	}
}

func TestChromeRootsEmbeddedConstraintsAndCount(t *testing.T) {
	pool, count := chromeroots.Pool()
	if pool == nil || count != 95 {
		t.Fatalf("expected 95 Chrome Root Store trust_anchors (excluding additional_certs), got %d (%s)", count, chromeroots.StoreVersion)
	}
	if c := chromeroots.ConstraintCount(); c < 40 {
		t.Fatalf("expected >=40 constrained Chrome trust anchors loaded from constraints.json, got %d", c)
	}
}

func TestGoAndELFFindingsHonestyAndStableIDs(t *testing.T) {
	// Go < 1.24 MUST NOT blindly claim classical_only (third-party libs may exist)
	fOld := buildGoBinaryFinding("proc-go-app-"+stableShortHash("/usr/local/bin/app"), "app", "/usr/local/bin/app", "go1.22.5", 4242, "app.service")
	if fOld.EvidenceState != "unknown" || fOld.EvidenceModel == nil || fOld.EvidenceModel.Capability.Scope != "toolchain" {
		t.Fatalf("Go < 1.24 must be conservative unknown/toolchain, got: %+v", fOld)
	}
	if strings.Contains(fOld.ID, "4242") {
		t.Fatalf("Finding ID must NOT contain transient PID: %s", fOld.ID)
	}

	// ELF BoringSSL/Rustls hints must populate conservative inferred Finding
	elfF := buildELFCryptoFinding("proc-elf-crypto-envoy-"+stableShortHash("/usr/bin/envoy"), host.ProcessOwner{
		PID:         9911,
		Comm:        "envoy",
		ExePath:     "/usr/bin/envoy",
		DTNeeded:    []string{"libssl.so.3"},
		CryptoHints: []string{"hint:boringssl-with-mlkem (static .rodata markers)"},
	})
	if elfF.EvidenceState != "capable" || elfF.EvidenceModel == nil || elfF.EvidenceModel.Capability.Status != "inferred" || elfF.EvidenceModel.Verification.Status != "not_tested" {
		t.Fatalf("ELF crypto hint must remain inferred/not_tested: %+v", elfF)
	}
}

func TestHostRootMountedAuditAndSARIFOutput(t *testing.T) {
	root := t.TempDir()
	outDir := filepath.Join(t.TempDir(), "out")

	// Build a synthetic read-only mounted Linux host root (/host)
	for _, d := range []string{
		"etc/caddy",
		"etc/haproxy",
		"etc/apache2/mods-enabled",
		"etc/crypto-policies/state",
		"var/lib/dpkg",
		"proc/sys/kernel",
	} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(root, "etc/hostname"), []byte("mounted-k8s-node-01\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "etc/machine-id"), []byte("abcdef1234567890abcdef1234567890\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "etc/os-release"), []byte("PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "proc/sys/kernel/osrelease"), []byte("6.12.9-cloud\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "etc/crypto-policies/state/current"), []byte("DEFAULT\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "var/lib/dpkg/status"), []byte("Package: libssl3t64\nStatus: install ok installed\nVersion: 3.5.5-1\n\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "etc/caddy/Caddyfile"), []byte("example.com {\n  tls {\n    curves x25519\n  }\n}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "etc/haproxy/haproxy.cfg"), []byte("global\n  ssl-default-bind-curves X25519MLKEM768:X25519\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "etc/apache2/mods-enabled/ssl.conf"), []byte("SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519\n"), 0o644)

	rep, err := RunHostAudit(ProbeOptions{
		HostRoot:   root,
		OutDir:     outDir,
		RedactFull: true,
		HostSalt:   "k8s-cluster-1",
		Policy:     "nist-ir-8547",
	})
	if err != nil {
		t.Fatalf("RunHostAudit --host-root failed: %v", err)
	}
	if rep.OS != "Debian GNU/Linux 13 (trixie)" || rep.Kernel != "6.12.9-cloud" {
		t.Fatalf("expected mounted OS/kernel, got os=%q kernel=%q", rep.OS, rep.Kernel)
	}
	if rep.EvaluatedPolicy != "nist-ir-8547" {
		t.Fatalf("expected evaluatedPolicy=nist-ir-8547, got %q", rep.EvaluatedPolicy)
	}
	if !strings.Contains(rep.NamespaceNote, "--host-root") {
		t.Fatalf("expected NamespaceNote to record --host-root, got %q", rep.NamespaceNote)
	}

	foundIDs := map[string]AuditFinding{}
	for _, f := range rep.Findings {
		foundIDs[f.ID] = f
	}
	for _, want := range []string{"pkg-dpkg-libssl3t64", "config-caddy", "config-haproxy", "config-apache", "system-crypto-policy"} {
		if _, ok := foundIDs[want]; !ok {
			t.Fatalf("missing expected --host-root finding %s (got keys: %v)", want, foundIDs)
		}
	}
	if foundIDs["config-caddy"].EvidenceState != "classical_only" || foundIDs["config-caddy"].EvidenceModel.PolicyResult != "non_compliant" {
		t.Fatalf("expected Caddy legacy curve lock to be non_compliant under nist-ir-8547: %+v", foundIDs["config-caddy"])
	}
	if _, err := os.Stat(filepath.Join(outDir, "report.sarif.json")); err != nil {
		t.Fatalf("missing report.sarif.json artifact: %v", err)
	}

	// P1-1: Verify --host-root strictly rejects escaping file and directory symlinks!
	outsideDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(outsideDir, "secret-host"), []byte("ESCAPED-HOST\n"), 0o644)
	outsideCaddy := filepath.Join(outsideDir, "outside-caddy")
	_ = os.MkdirAll(outsideCaddy, 0o755)
	_ = os.WriteFile(filepath.Join(outsideCaddy, "Caddyfile"), []byte("evil.test {\n  tls {\n    curves x25519\n  }\n}\n"), 0o644)

	escapeRoot := t.TempDir()
	_ = os.MkdirAll(filepath.Join(escapeRoot, "etc"), 0o755)
	_ = os.Symlink(filepath.Join(outsideDir, "secret-host"), filepath.Join(escapeRoot, "etc/hostname"))
	_ = os.Symlink(outsideCaddy, filepath.Join(escapeRoot, "etc/caddy"))

	escRep, err := RunHostAudit(ProbeOptions{HostRoot: escapeRoot})
	if err != nil {
		t.Fatalf("RunHostAudit with escaping symlinks failed unexpectedly: %v", err)
	}
	if escRep.Hostname == "ESCAPED-HOST" {
		t.Fatalf("--host-root followed escaping symlink for /etc/hostname!")
	}
	for _, f := range escRep.Findings {
		if f.ID == "config-caddy" {
			t.Fatalf("--host-root followed escaping directory symlink for /etc/caddy: %+v", f)
		}
	}
}
