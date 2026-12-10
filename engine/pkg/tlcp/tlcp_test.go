package tlcp

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProbeTLCPWireMockServerHelloAndDualCert(t *testing.T) {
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
		buf := make([]byte, 2048)
		_, _ = conn.Read(buf)

		// Craft valid TLCP 1.1 (0x0101) ServerHello selecting ECC_SM4_GCM_SM3 (0xe051)
		shBody := make([]byte, 2+32+1+2+1)
		shBody[0], shBody[1] = 0x01, 0x01 // TLCP 1.1
		shBody[34] = 0x00                 // session id len = 0
		binary.BigEndian.PutUint16(shBody[35:37], 0xe051)
		shBody[37] = 0x00 // compression null

		shHS := append([]byte{2, 0, 0, byte(len(shBody))}, shBody...)

		// Craft mock dual-cert Certificate message (2 dummy certs: signing + encryption)
		certA := []byte{0x30, 0x82, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04}
		certB := []byte{0x30, 0x82, 0x00, 0x04, 0x05, 0x06, 0x07, 0x08}
		var list []byte
		for _, c := range [][]byte{certA, certB} {
			list = append(list, 0, 0, byte(len(c)))
			list = append(list, c...)
		}
		certBody := append([]byte{0, 0, byte(len(list))}, list...)
		certHS := append([]byte{11, 0, 0, byte(len(certBody))}, certBody...)

		combined := append(shHS, certHS...)
		rec := make([]byte, 5+len(combined))
		rec[0] = 0x16
		rec[1], rec[2] = 0x01, 0x01
		binary.BigEndian.PutUint16(rec[3:5], uint16(len(combined)))
		copy(rec[5:], combined)
		_, _ = conn.Write(rec)
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	obs := ProbeTLCPWire(context.Background(), "127.0.0.1", "gm.example.cn", tcpAddr.Port)
	if obs.Status != "tlcp_server_hello_observed" {
		t.Fatalf("expected tlcp_server_hello_observed, got %+v", obs)
	}
	if obs.CipherSuite != "ECC_SM4_GCM_SM3" || obs.CipherSuiteHex != "0xe051" {
		t.Fatalf("unexpected cipher suite: %+v", obs)
	}
	if obs.DualCertCount != 2 {
		t.Fatalf("expected 2 dual certs (sign+enc), got %d", obs.DualCertCount)
	}
}

func TestProbeTLCPWireRejectsTLSAlert(t *testing.T) {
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
		_, _ = io.ReadAtLeast(conn, make([]byte, 5), 5)
		// TLS 1.2 fatal protocol_version alert (70)
		_, _ = conn.Write([]byte{21, 0x03, 0x03, 0x00, 0x02, 2, 70})
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	obs := ProbeTLCPWire(context.Background(), "127.0.0.1", "tls.example.com", tcpAddr.Port)
	if obs.Status != "not_tlcp" {
		t.Fatalf("expected not_tlcp on TLS alert, got %+v", obs)
	}
}

func TestProbeTLCPWireRejectsMalformedZeroLengthServerHello(t *testing.T) {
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
		_, _ = io.ReadAtLeast(conn, make([]byte, 5), 5)
		// Malformed 42-byte record: ServerHello declaring hsLen=0 followed by 0x0101 padding (Codex P1-3)
		payload := make([]byte, 42)
		payload[0] = 2 // ServerHello
		// payload[1..3] = 0 (invalid zero-length body!)
		payload[4], payload[5] = 0x01, 0x01
		rec := append([]byte{0x16, 0x01, 0x01, 0x00, 42}, payload...)
		_, _ = conn.Write(rec)
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	obs := ProbeTLCPWire(context.Background(), "127.0.0.1", "bad.example.cn", tcpAddr.Port)
	if obs.Status != "probe_failed" {
		t.Fatalf("malformed zero-length ServerHello MUST be probe_failed, got %+v", obs)
	}
}

func TestLoadCABundleSecurityAndNoPathLeak(t *testing.T) {
	secretDir := filepath.Join(t.TempDir(), "super-secret-customer-tenant")
	if err := os.MkdirAll(secretDir, 0o700); err != nil {
		t.Fatal(err)
	}
	missingPath := filepath.Join(secretDir, "missing-private-ca.pem")
	if _, err := LoadCABundle(missingPath); err == nil {
		t.Fatal("expected error for missing CA bundle")
	} else if strings.Contains(err.Error(), "super-secret-customer-tenant") || strings.Contains(err.Error(), "missing-private-ca.pem") {
		t.Fatalf("CA loader leaked filesystem path in error: %v", err)
	}

	// Directory rejected without path leak
	if _, err := LoadCABundle(secretDir); err == nil {
		t.Fatal("expected error for directory path")
	} else if strings.Contains(err.Error(), "super-secret-customer-tenant") {
		t.Fatalf("CA loader leaked directory path in error: %v", err)
	}

	// Non-PEM rejected without path leak
	badPEM := filepath.Join(secretDir, "not-a-cert.pem")
	if err := os.WriteFile(badPEM, []byte("hello world not a cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCABundle(badPEM); err == nil {
		t.Fatal("expected error for non-PEM file")
	} else if strings.Contains(err.Error(), "super-secret-customer-tenant") || strings.Contains(err.Error(), "not-a-cert.pem") {
		t.Fatalf("CA loader leaked non-PEM path in error: %v", err)
	}

	// Oversized (>2 MiB) rejected without path leak
	hugePEM := filepath.Join(secretDir, "huge-ca.pem")
	if err := os.WriteFile(hugePEM, make([]byte, maxCABundleBytes+16), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCABundle(hugePEM); err == nil {
		t.Fatal("expected error for oversized CA bundle")
	} else if strings.Contains(err.Error(), "super-secret-customer-tenant") {
		t.Fatalf("CA loader leaked oversized path in error: %v", err)
	}

	// Valid PEM block followed by trailing corrupt/truncated PEM must be rejected (Codex P1-3)
	corruptTrail := filepath.Join(secretDir, "corrupt-trailing-ca.pem")
	corruptBody := "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nTRUNCATED"
	if err := os.WriteFile(corruptTrail, []byte(corruptBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCABundle(corruptTrail); err == nil {
		t.Fatal("expected error for valid PEM followed by truncated PEM")
	} else if strings.Contains(err.Error(), "super-secret-customer-tenant") || strings.Contains(err.Error(), "corrupt-trailing-ca.pem") {
		t.Fatalf("CA loader leaked corrupt trailing path in error: %v", err)
	}
}

func TestSanitizePeerTextAndResolveSNI(t *testing.T) {
	got := SanitizePeerText("CN=evil\x1b[31mred\x1b[0m\nnext\r\tline\x00tail", 64)
	if strings.Contains(got, "\x1b") || strings.Contains(got, "\n") || strings.Contains(got, "\x00") {
		t.Fatalf("control/ANSI chars survived sanitization: %q", got)
	}
	if got != "CN=evilred  line tail" && got != "CN=evilred next  linetail" {
		// Verify exact expected normalization: \n -> ' ', \r -> ' ', \t -> ' ', \x00 dropped
		if got != "CN=evilred next  linetail" {
			t.Fatalf("unexpected sanitized string: %q", got)
		}
	}

	sni, verify, isIP := ResolveSNIAndVerify(ProbeOptions{DialHost: "127.0.0.1", ServerName: "127.0.0.1"})
	if sni != "" || verify != "127.0.0.1" || !isIP {
		t.Fatalf("IP literal must never be sent as SNI: sni=%q verify=%q isIP=%v", sni, verify, isIP)
	}

	// DNS DialHost without explicit ServerName automatically sends DNS SNI (Codex P2-7)
	sni, verify, isIP = ResolveSNIAndVerify(ProbeOptions{DialHost: "gm.example.cn"})
	if sni != "gm.example.cn" || verify != "gm.example.cn" || isIP {
		t.Fatalf("DNS DialHost should default SNI and verifyName: sni=%q verify=%q isIP=%v", sni, verify, isIP)
	}

	// Explicit ServerName overrides DialHost
	sni, verify, isIP = ResolveSNIAndVerify(ProbeOptions{DialHost: "127.0.0.1", ServerName: "gm.example.cn"})
	if sni != "gm.example.cn" || verify != "gm.example.cn" || isIP {
		t.Fatalf("DNS SNI resolution mismatch: sni=%q verify=%q isIP=%v", sni, verify, isIP)
	}
}
