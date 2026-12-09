package probe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/updatetls/updatetls/engine/pkg/host"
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

func TestAnalyzeDERChainChrome2027Fixtures(t *testing.T) {
	leafP256 := makeTestCert(t, "example.com", elliptic.P256(), false)
	caP384 := makeTestCert(t, "Test Intermediate P384", elliptic.P384(), true)
	res1 := AnalyzeDERChain([]*x509.Certificate{leafP256, caP384})
	if res1.Status != "not_observed_in_served_chain" || !res1.LeafIsP256 || len(res1.AffectedCAs) != 0 {
		t.Fatalf("P-256 leaf must not trigger P-256 CA alert: %+v", res1)
	}

	caP256 := makeTestCert(t, "Test Intermediate P256", elliptic.P256(), true)
	res2 := AnalyzeDERChain([]*x509.Certificate{leafP256, caP256})
	if res2.Status != "observed_p256_ca" || len(res2.AffectedCAs) != 1 {
		t.Fatalf("P-256 intermediate CA must trigger observed_p256_ca: %+v", res2)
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
