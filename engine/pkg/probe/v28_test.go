package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/updatetls/updatetls/engine/pkg/host"
)

// TestChrome2027ZLintEdgeCases verifies all 9 edge cases from ZLint v3.7.4-rc1
// e_ca_ecdsa_p256_key_not_allowed against IsChrome2027AffectedCACert.
func TestChrome2027ZLintEdgeCases(t *testing.T) {
	p256Key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384Key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p521Key, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)

	mkCert := func(tmpl *x509.Certificate, pub any, signer any) *x509.Certificate {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, signer)
		if err != nil {
			t.Fatalf("CreateCertificate failed: %v", err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("ParseCertificate failed: %v", err)
		}
		return c
	}

	now := time.Now().UTC()
	cases := []struct {
		name string
		cert *x509.Certificate
		want bool
	}{
		{
			name: "Sub-CA with serverAuth EKU and P-256 key",
			cert: mkCert(&x509.Certificate{
				SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "P256 SubCA ServerAuth"},
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}, &p256Key.PublicKey, p256Key),
			want: true,
		},
		{
			name: "Sub-CA without EKU extension and P-256 key (unrestricted applies)",
			cert: mkCert(&x509.Certificate{
				SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "P256 SubCA NoEKU"},
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
			}, &p256Key.PublicKey, p256Key),
			want: true,
		},
		{
			name: "Old 2016 Sub-CA with P-256 key (applies regardless of issuance date)",
			cert: mkCert(&x509.Certificate{
				SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "P256 SubCA 2016"},
				NotBefore: time.Date(2016, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
				IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
			}, &p256Key.PublicKey, p256Key),
			want: true,
		},
		{
			name: "Self-signed Root CA with P-256 key",
			cert: mkCert(&x509.Certificate{
				SerialNumber: big.NewInt(4), Subject: pkix.Name{CommonName: "P256 Root"},
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
			}, &p256Key.PublicKey, p256Key),
			want: true,
		},
		{
			name: "Sub-CA with P-384 key",
			cert: mkCert(&x509.Certificate{
				SerialNumber: big.NewInt(5), Subject: pkix.Name{CommonName: "P384 SubCA"},
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}, &p384Key.PublicKey, p384Key),
			want: false,
		},
		{
			name: "Sub-CA with P-521 key",
			cert: mkCert(&x509.Certificate{
				SerialNumber: big.NewInt(6), Subject: pkix.Name{CommonName: "P521 SubCA"},
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}, &p521Key.PublicKey, p521Key),
			want: false,
		},
		{
			name: "Sub-CA with RSA key",
			cert: mkCert(&x509.Certificate{
				SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "RSA SubCA"},
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}, &rsaKey.PublicKey, rsaKey),
			want: false,
		},
		{
			name: "S/MIME-only Sub-CA with P-256 key (not serverAuth)",
			cert: mkCert(&x509.Certificate{
				SerialNumber: big.NewInt(8), Subject: pkix.Name{CommonName: "P256 SMIME SubCA"},
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
			}, &p256Key.PublicKey, p256Key),
			want: false,
		},
		{
			name: "Subscriber (leaf) certificate with P-256 key",
			cert: mkCert(&x509.Certificate{
				SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "leaf.example.com"},
				DNSNames:  []string{"leaf.example.com"},
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				IsCA: false, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}, &p256Key.PublicKey, p256Key),
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsChrome2027AffectedCACert(tc.cert); got != tc.want {
				t.Fatalf("IsChrome2027AffectedCACert(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

type prefixConn struct {
	net.Conn
	prefix []byte
}

func (p *prefixConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

// TestPQCMiddleboxFallback verifies that when a host drops large hybrid ML-KEM ClientHellos (EOF),
// scanPinnedPublicHost falls back to a classical ClientHello and reports pqcMiddleboxIntolerance=true.
func TestPQCMiddleboxFallback(t *testing.T) {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject:      pkix.Name{CommonName: "middlebox.test"},
		DNSNames:     []string{"middlebox.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &leafKey.PublicKey, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	srvCert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: leafKey}
	srvTLS := &tls.Config{
		Certificates:     []tls.Certificate{srvCert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				hdr := make([]byte, 5)
				if _, err := io.ReadFull(conn, hdr); err != nil {
					return
				}
				recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
				// Simulate DPI/middlebox dropping ClientHello records > 1000 bytes (hybrid ML-KEM)
				if recLen > 1000 {
					return
				}
				pc := &prefixConn{Conn: conn, prefix: hdr}
				tc := tls.Server(pc, srvTLS)
				_ = tc.Handshake()
			}(c)
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	obs, err := scanPinnedPublicHost(ctx, "middlebox.test", port, "tls", netip.MustParseAddr("127.0.0.1"), []string{"127.0.0.1"})
	if err != nil {
		t.Fatalf("expected middlebox fallback to succeed, got error: %v", err)
	}
	if !obs.TLS.PQCMiddleboxIntolerance || !obs.TLS.HybridFallbackObserved || obs.TLS.HybridFailureKind != "transport_drop" || obs.TLS.HybridFailureError == "" {
		t.Fatalf("expected transport_drop fallback fields populated, got: %+v", obs.TLS)
	}
	if obs.TLS.IsHybridMLKEM {
		t.Fatalf("fallback connection must not report isHybridMlKem=true")
	}
	if !obs.Dimensions.ClassicalFallback.Supported {
		t.Fatalf("expected classical fallback supported=true")
	}
	if obs.HandshakeWire.MTURiskLevel != "elevated" {
		t.Fatalf("expected mtuRiskLevel=elevated on middlebox drop, got %q", obs.HandshakeWire.MTURiskLevel)
	}
	if obs.Chrome2027.LeafKeyDetail != "ECDSA P-256" {
		t.Fatalf("expected leaf certificate analysis to complete on fallback, got %+v", obs.Chrome2027)
	}
}

// TestMLDSA65CertificateHandshakeInterop verifies end-to-end Go 1.27.5 ML-DSA-65 X.509 certificate
// handshake detection and Dimensions.Authentication.Type == "mldsa_x509".
func TestMLDSA65CertificateHandshakeInterop(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey failed: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(200),
		Subject:      pkix.Name{CommonName: "mldsa65.test"},
		DNSNames:     []string{"mldsa65.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatalf("CreateCertificate(ML-DSA-65) failed: %v", err)
	}
	srvCert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{srvCert},
		MinVersion:   tls.VersionTLS13,
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	obs, err := scanPinnedPublicHost(ctx, "mldsa65.test", port, "tls", netip.MustParseAddr("127.0.0.1"), []string{"127.0.0.1"})
	if err != nil {
		t.Fatalf("scanPinnedPublicHost(ML-DSA-65) failed: %v", err)
	}
	if obs.Dimensions.Authentication.Type != "mldsa_x509" {
		t.Fatalf("expected authentication.type=mldsa_x509, got %+v", obs.Dimensions.Authentication)
	}
	if obs.Chrome2027.LeafKeyDetail != "ML-DSA-65" {
		t.Fatalf("expected LeafKeyDetail=ML-DSA-65, got %q (sig=%q)", obs.Chrome2027.LeafKeyDetail, obs.Chrome2027.LeafSignatureAlgorithm)
	}
	if !obs.TLS.IsHybridMLKEM {
		t.Fatalf("expected hybrid ML-KEM negotiation with Go 1.27.5 TLS server, got %+v", obs.TLS)
	}
}

// TestRunHostAudit_Rocky9CryptoPolicyClassicalPinned verifies end-to-end that --host-root on a
// Rocky 9 filesystem with DEFAULT opensslcnf.config flags system-crypto-policy as classical_only / disabled.
func TestRunHostAudit_Rocky9CryptoPolicyClassicalPinned(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/hostname", "rocky9-node")
	write("etc/os-release", `PRETTY_NAME="Rocky Linux 9.4 (Blue Onyx)"`)
	write("etc/crypto-policies/state/current", "DEFAULT\n")
	write("usr/share/crypto-policies/DEFAULT/opensslcnf.config", "Groups = *X25519:secp256r1:secp384r1\n")
	if err := os.MkdirAll(filepath.Join(root, "etc/crypto-policies/back-ends"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/share/crypto-policies/DEFAULT/opensslcnf.config", filepath.Join(root, "etc/crypto-policies/back-ends/opensslcnf.config")); err != nil {
		t.Fatal(err)
	}

	rep, err := RunHostAudit(ProbeOptions{HostRoot: root, OutDir: ""})
	if err != nil {
		t.Fatalf("RunHostAudit failed: %v", err)
	}
	var pol *AuditFinding
	for i := range rep.Findings {
		if rep.Findings[i].ID == "system-crypto-policy" {
			pol = &rep.Findings[i]
			break
		}
	}
	if pol == nil {
		t.Fatal("missing system-crypto-policy finding")
	}
	if pol.EvidenceState != "classical_only" || pol.EvidenceModel == nil || pol.EvidenceModel.Activation.Status != "disabled" {
		t.Fatalf("expected Rocky 9 DEFAULT to report classical_only + activation=disabled, got %+v (em=%+v)", pol, pol.EvidenceModel)
	}
}

// TestConfigLibraryMismatchAdvisoryConservative verifies Codex P1-11:
// 1) Static BoringSSL nginx MUST NOT trigger a false-positive mismatch advisory.
// 2) Running nginx mapping OpenSSL 3.0.15 alongside ML-KEM config emits a conservative unknown advisory.
func TestConfigLibraryMismatchAdvisoryConservative(t *testing.T) {
	repStatic := &HostAuditReport{
		Findings: []AuditFinding{
			{ID: "config-nginx", EvidenceKind: "configured", EvidenceState: "configured", AlgorithmsFound: []string{"X25519MLKEM768"}},
		},
	}
	discBoring := &host.DiscoveryResult{
		Listeners: []host.ListenerEntry{{
			Owners: []host.ProcessOwner{{
				PID:         100,
				Comm:        "nginx",
				CryptoHints: []string{"boringssl-with-mlkem"},
				CryptoLibs:  []host.MappedCryptoLib{{ForkFamily: "openssl", EmbeddedVersion: "3.0.15"}},
			}},
		}},
	}
	appendConfigLibraryMismatchAdvisories(repStatic, discBoring)
	if len(repStatic.Findings) != 1 {
		t.Fatalf("static/bundled BoringSSL nginx must NOT emit false-positive advisory: %+v", repStatic.Findings)
	}

	repDynamic := &HostAuditReport{
		Findings: []AuditFinding{
			{ID: "config-nginx", EvidenceKind: "configured", EvidenceState: "configured", AlgorithmsFound: []string{"X25519MLKEM768"}},
		},
	}
	discOldOSSL := &host.DiscoveryResult{
		Listeners: []host.ListenerEntry{{
			Owners: []host.ProcessOwner{{
				PID:        200,
				Comm:       "nginx",
				CryptoLibs: []host.MappedCryptoLib{{ForkFamily: "openssl", EmbeddedVersion: "3.0.15"}},
			}},
		}},
	}
	appendConfigLibraryMismatchAdvisories(repDynamic, discOldOSSL)
	if len(repDynamic.Findings) != 2 || repDynamic.Findings[1].EvidenceState != "unknown" || repDynamic.Findings[1].ID != "advisory-cfg-lib-nginx" {
		t.Fatalf("expected conservative unknown advisory for mapped OpenSSL 3.0.15 nginx, got %+v", repDynamic.Findings)
	}
}
