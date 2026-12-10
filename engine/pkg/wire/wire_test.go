package wire

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func TestParseTargetsContract(t *testing.T) {
	// Multi-target URL parsing with IPv6 and per-target SNI
	specs, err := ParseTargets([]string{
		"https://127.0.0.1:443?sni=api.example.com",
		"https://[::1]:8443?sni=v6.example.com&verify=strict",
		"ssh://127.0.0.1:22",
		"postgres://127.0.0.1:5432?mode=auto",
	}, "", false)
	if err != nil {
		t.Fatalf("valid multi-target failed: %v", err)
	}
	if len(specs) != 4 || specs[0].SNI != "api.example.com" || specs[1].Addr != "[::1]:8443" || specs[1].VerifyMode != "strict" || specs[3].PGMode != "auto" {
		t.Fatalf("unexpected specs: %+v", specs)
	}

	// Bare IP target must NOT default SNI to "localhost"
	bareSpecs, err := ParseTargets([]string{"127.0.0.1:443"}, "", false)
	if err != nil || bareSpecs[0].SNI != "" {
		t.Fatalf("bare IP target should have empty SNI, got %+v err=%v", bareSpecs, err)
	}

	// Reject ambiguous --sni with multiple targets
	if _, err := ParseTargets([]string{"https://127.0.0.1:443", "https://127.0.0.1:8443"}, "dup.example.com", false); err == nil {
		t.Fatal("expected ambiguous --sni with multiple targets to fail")
	}
	// Reject non-loopback unless explicitly allowed
	if _, err := ParseTargets([]string{"https://10.0.0.5:443"}, "", false); err == nil {
		t.Fatal("expected non-loopback target to be blocked by default")
	}
	if _, err := ParseTargets([]string{"https://10.0.0.5:443"}, "", true); err != nil {
		t.Fatalf("expected non-loopback opt-in to succeed: %v", err)
	}
	// Reject credentials, unknown query keys, & verify=strict on raw IP without ?sni= (Pi P2-7/P2-13)
	if _, err := ParseTargets([]string{"https://user:pass@127.0.0.1:443"}, "", false); err == nil || !errors.Is(err, ErrInvalidTargetSpec) {
		t.Fatalf("expected ErrInvalidTargetSpec for credentials, got %v", err)
	}
	if _, err := ParseTargets([]string{"https://127.0.0.1:443?evil=1"}, "", false); err == nil || !errors.Is(err, ErrInvalidTargetSpec) {
		t.Fatalf("expected ErrInvalidTargetSpec for unknown query param, got %v", err)
	}
	// verify=strict on literal IP is permitted (verifies against IP SAN without sending IP literal as SNI — Codex P2-5)
	if specsIPStrict, err := ParseTargets([]string{"https://127.0.0.1:443?verify=strict"}, "", false); err != nil || len(specsIPStrict) != 1 || specsIPStrict[0].VerifyMode != "strict" || specsIPStrict[0].SNI != "" {
		t.Fatalf("expected verify=strict on literal IP to succeed without inventing SNI, got specs=%+v err=%v", specsIPStrict, err)
	}
}

func makeSSHPacket(payload []byte) []byte {
	// RFC 4253 §6: total (4 + 1 + len(payload) + padLen) must be multiple of 8, padLen >= 4
	base := 5 + len(payload)
	padLen := 8 - (base % 8)
	if padLen < 4 {
		padLen += 8
	}
	pktLen := uint32(1 + len(payload) + padLen)
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, pktLen)
	buf.WriteByte(byte(padLen))
	buf.Write(payload)
	buf.Write(make([]byte, padLen))
	return buf.Bytes()
}

func makeKexInitPayload(kex, hostKeys string) []byte {
	var buf bytes.Buffer
	buf.WriteByte(20) // SSH_MSG_KEXINIT
	buf.Write(make([]byte, 16))
	lists := []string{kex, hostKeys, "aes256-gcm", "aes256-gcm", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""}
	for _, s := range lists {
		_ = binary.Write(&buf, binary.BigEndian, uint32(len(s)))
		buf.WriteString(s)
	}
	buf.WriteByte(0)
	_ = binary.Write(&buf, binary.BigEndian, uint32(0))
	return buf.Bytes()
}

func TestProbeSSHKexInitMock(t *testing.T) {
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
		// Read client banner
		_, _ = bufio.NewReader(conn).ReadString('\n')
		// Send pre-banner notice lines per RFC 4253 §4.2 + identification
		_, _ = conn.Write([]byte("Authorized access only.\r\nSSH-2.0-OpenSSH_10.0p2\r\n"))
		// Send an SSH_MSG_IGNORE before KEXINIT to verify pre-KEX skipping
		_, _ = conn.Write(makeSSHPacket([]byte{2, 0, 0, 0, 0}))
		// Send real KEXINIT with ML-KEM + pseudo algorithms
		kex := "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ext-info-s,kex-strict-s-v00@openssh.com"
		_, _ = conn.Write(makeSSHPacket(makeKexInitPayload(kex, "ssh-ed25519,rsa-sha2-512")))
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	obs, err := ProbeSSHKexInit(ctx, ln.Addr().String())
	if err != nil {
		t.Fatalf("ProbeSSHKexInit failed: %v", err)
	}
	if obs.ServerBanner != "SSH-2.0-OpenSSH_10.0p2" || obs.PreBannerLines != 1 {
		t.Fatalf("unexpected banner/prebanner: %+v", obs)
	}
	if !obs.HasMLKEM768 || !obs.MLKEMPreferred || !obs.HasSNTRUP761 {
		t.Fatalf("expected ML-KEM preferred & sntrup761 present: %+v", obs)
	}
	if len(obs.PseudoAlgorithms) != 2 || len(obs.KexAlgorithms) != 3 {
		t.Fatalf("expected 2 pseudo and 3 real KEX algorithms: pseudo=%v real=%v", obs.PseudoAlgorithms, obs.KexAlgorithms)
	}
}

func makeSelfSignedCert(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestProbeLocalTLSAndPostgresModes(t *testing.T) {
	cert := makeSelfSignedCert(t, "local.test")

	// 1. Local TLS server negotiating X25519MLKEM768
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tlsLn.Close()
	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	obs, err := ProbeLocalTLS(ctx, TargetSpec{Addr: tlsLn.Addr().String(), SNI: "local.test", VerifyMode: "diagnostic"})
	if err != nil {
		t.Fatalf("ProbeLocalTLS failed: %v", err)
	}
	if !obs.IsHybridMLKEM || obs.NegotiatedGroup != "X25519MLKEM768" {
		t.Fatalf("expected X25519MLKEM768, got %+v", obs)
	}
	if obs.CertVerifyStatus != "unverified" {
		t.Fatalf("self-signed cert must report unverified, got %s", obs.CertVerifyStatus)
	}

	// 2. Mock PostgreSQL SSLRequest ('S' -> TLS 1.3 X25519MLKEM768)
	pgLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pgLn.Close()
	go func() {
		conn, err := pgLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req := make([]byte, 8)
		if _, err := io.ReadFull(conn, req); err != nil {
			return
		}
		if !bytes.Equal(req, pgSSLRequestMsg) {
			return
		}
		_, _ = conn.Write([]byte{'S'})
		srv := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
		_ = srv.Handshake()
	}()

	pgObs, err := ProbePostgresTLS(ctx, TargetSpec{Addr: pgLn.Addr().String(), PGMode: "sslrequest", VerifyMode: "diagnostic"})
	if err != nil {
		t.Fatalf("ProbePostgresTLS sslrequest failed: %v", err)
	}
	if pgObs.ModeObserved != "sslrequest" || !pgObs.IsHybridMLKEM {
		t.Fatalf("expected sslrequest hybrid ML-KEM, got %+v", pgObs)
	}

	// 3. Mock PostgreSQL 17+ Direct TLS ALPN "postgresql"
	pgDirectLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"postgresql"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pgDirectLn.Close()
	go func() {
		conn, err := pgDirectLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.(*tls.Conn).Handshake()
	}()

	pgDirectObs, err := ProbePostgresTLS(ctx, TargetSpec{Addr: pgDirectLn.Addr().String(), PGMode: "direct", VerifyMode: "diagnostic"})
	if err != nil {
		t.Fatalf("ProbePostgresTLS direct failed: %v", err)
	}
	if pgDirectObs.ModeObserved != "direct_alpn" || pgDirectObs.ALPN != "postgresql" || !pgDirectObs.IsHybridMLKEM {
		t.Fatalf("expected direct_alpn with postgresql ALPN + ML-KEM, got %+v", pgDirectObs)
	}

	// 4. Mock PostgreSQL Declined ('N')
	pgNoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pgNoLn.Close()
	go func() {
		conn, err := pgNoLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req := make([]byte, 8)
		_, _ = io.ReadFull(conn, req)
		_, _ = conn.Write([]byte{'N'})
	}()
	pgNoObs, err := ProbePostgresTLS(ctx, TargetSpec{Addr: pgNoLn.Addr().String(), PGMode: "sslrequest"})
	if err != nil || pgNoObs.ModeObserved != "declined" || !strings.EqualFold(pgNoObs.ResponseByte, "N") {
		t.Fatalf("expected declined 'N', got %+v err=%v", pgNoObs, err)
	}
}

func TestParseTargets_GMSchemes(t *testing.T) {
	specs, err := ParseTargets([]string{
		"tlcp://127.0.0.1:4433?sni=gm.example.cn&verify=strict",
		"gm-tls13://127.0.0.1:4434?sni=gm.example.cn&mode=sm2-pqc",
		"gm-tls13://127.0.0.1",
	}, "", false)
	if err != nil {
		t.Fatalf("ParseTargets GM schemes failed: %v", err)
	}
	if len(specs) != 3 {
		t.Fatalf("expected 3 specs, got %d", len(specs))
	}
	if specs[0].Scheme != "tlcp" || specs[0].Port != 4433 || specs[0].VerifyMode != "strict" || specs[0].SNI != "gm.example.cn" {
		t.Fatalf("unexpected tlcp spec: %+v", specs[0])
	}
	if specs[1].Scheme != "gm-tls13" || specs[1].GMMode != "sm2-pqc" {
		t.Fatalf("unexpected gm-tls13 sm2-pqc spec: %+v", specs[1])
	}
	if specs[2].Scheme != "gm-tls13" || specs[2].Port != 443 || specs[2].GMMode != "rfc8998" {
		t.Fatalf("unexpected gm-tls13 default spec: %+v", specs[2])
	}

	// Reject invalid mode on gm-tls13, mode on tlcp, and non-loopback without opt-in
	for _, bad := range []string{
		"gm-tls13://127.0.0.1:443?mode=invalid",
		"tlcp://127.0.0.1:443?mode=rfc8998",
		"tlcp://10.0.0.5:443",
	} {
		if _, err := ParseTargets([]string{bad}, "", false); err == nil {
			t.Fatalf("expected ParseTargets to reject %q", bad)
		}
	}
}
