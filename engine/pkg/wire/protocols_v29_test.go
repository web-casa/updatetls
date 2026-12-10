package wire

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func makeTestServerTLSConfig(t *testing.T, nextProtos []string) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "local.test"},
		DNSNames:     []string{"local.test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   nextProtos,
	}
}

func buildMySQLv10Greeting(ver string, caps uint32) []byte {
	var body []byte
	body = append(body, 0x0a)
	body = append(body, []byte(ver)...)
	body = append(body, 0x00)
	body = append(body, 1, 2, 3, 4) // conn_id
	body = append(body, 1, 2, 3, 4, 5, 6, 7, 8, 0x00)
	var capLow [2]byte
	binary.LittleEndian.PutUint16(capLow[:], uint16(caps&0xffff))
	body = append(body, capLow[:]...)
	body = append(body, 0x2d, 0x02, 0x00) // charset + status
	var capHigh [2]byte
	binary.LittleEndian.PutUint16(capHigh[:], uint16((caps>>16)&0xffff))
	body = append(body, capHigh[:]...)

	hdr := []byte{byte(len(body)), byte(len(body) >> 8), byte(len(body) >> 16), 0x00}
	return append(hdr, body...)
}

func TestMySQLTLSProbe_SSLRequestDeclinedAndErrPacket(t *testing.T) {
	srvTLS := makeTestServerTLSConfig(t, nil)

	// 1. MySQL 9.1 supporting CLIENT_PROTOCOL_41 | CLIENT_SSL -> hybrid ML-KEM upgrade!
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write(buildMySQLv10Greeting("9.1.0-test", mysqlCapProtocol41|mysqlCapSSL|mysqlCapLongPassword))
		var sslReq [36]byte
		if _, rErr := io.ReadFull(c, sslReq[:]); rErr != nil {
			return
		}
		if sslReq[3] != 1 {
			return
		}
		tc := tls.Server(c, srvTLS)
		_ = tc.Handshake()
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	specs, err := ParseTargets([]string{"mysql://127.0.0.1:" + strconv.Itoa(port)}, "", false)
	if err != nil {
		t.Fatal(err)
	}
	obs, err := ProbeMySQLTLS(context.Background(), specs[0])
	if err != nil {
		t.Fatalf("ProbeMySQLTLS failed: %v", err)
	}
	if obs.ModeObserved != "sslrequest" || !obs.IsHybridMLKEM || obs.ServerVersion != "9.1.0-test" {
		t.Fatalf("unexpected MySQL TLS observation: %+v", obs)
	}

	// 2. MySQL server without CLIENT_SSL -> declined
	lnDecl, _ := net.Listen("tcp", "127.0.0.1:0")
	defer lnDecl.Close()
	go func() {
		c, aErr := lnDecl.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write(buildMySQLv10Greeting("8.0.40-nossl", mysqlCapProtocol41))
	}()
	specsDecl, _ := ParseTargets([]string{"mysql://127.0.0.1:" + strconv.Itoa(lnDecl.Addr().(*net.TCPAddr).Port)}, "", false)
	obsDecl, err := ProbeMySQLTLS(context.Background(), specsDecl[0])
	if err != nil || obsDecl.ModeObserved != "declined" {
		t.Fatalf("expected declined without CLIENT_SSL, got obs=%+v err=%v", obsDecl, err)
	}

	// 3. MySQL ERR_Packet (0xff) -> server_error
	lnErr, _ := net.Listen("tcp", "127.0.0.1:0")
	defer lnErr.Close()
	go func() {
		c, aErr := lnErr.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		body := append([]byte{0xff, 0x6a, 0x04}, []byte("Host is not allowed")...)
		hdr := []byte{byte(len(body)), 0, 0, 0}
		_, _ = c.Write(append(hdr, body...))
	}()
	specsErr, _ := ParseTargets([]string{"mysql://127.0.0.1:" + strconv.Itoa(lnErr.Addr().(*net.TCPAddr).Port)}, "", false)
	obsErr, err := ProbeMySQLTLS(context.Background(), specsErr[0])
	if err == nil || obsErr.ModeObserved != "server_error" {
		t.Fatalf("expected server_error on ERR_Packet, got obs=%+v err=%v", obsErr, err)
	}
	if strings.Contains(err.Error(), "Host is not allowed") || strings.Contains(obsErr.ServerError, "Host is not allowed") {
		t.Fatalf("MySQL ERR_Packet raw server text MUST NOT be persisted (Codex P1-4): %q", err.Error())
	}
}

func TestSMTPAndIMAPStartTLSAndBufferedInjectionAndRedisALPN(t *testing.T) {
	srvTLS := makeTestServerTLSConfig(t, nil)

	// 1. SMTP STARTTLS success with multiline greeting & EHLO
	lnSMTP, _ := net.Listen("tcp", "127.0.0.1:0")
	defer lnSMTP.Close()
	go func() {
		c, aErr := lnSMTP.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte("220-mail.local ESMTP line 1\r\n220 Ready\r\n"))
		buf := make([]byte, 256)
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte("250-mail.local\r\n250-SIZE 10240000\r\n250 STARTTLS\r\n"))
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte("220 2.0.0 Go ahead\r\n"))
		tc := tls.Server(c, srvTLS)
		_ = tc.Handshake()
	}()
	sSMTP, err := ParseTargets([]string{"smtp://127.0.0.1:" + strconv.Itoa(lnSMTP.Addr().(*net.TCPAddr).Port)}, "", false)
	if err != nil {
		t.Fatal(err)
	}
	obsSMTP, err := ProbeSMTPStartTLS(context.Background(), sSMTP[0])
	if err != nil || obsSMTP.ModeObserved != "starttls" || !obsSMTP.IsHybridMLKEM {
		t.Fatalf("expected SMTP STARTTLS hybrid ML-KEM, got obs=%+v err=%v", obsSMTP, err)
	}

	// 2. SMTP pipelined extra plaintext bytes after 220 -> rejected cleanly
	lnInj, _ := net.Listen("tcp", "127.0.0.1:0")
	defer lnInj.Close()
	go func() {
		c, aErr := lnInj.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte("220 mail.local\r\n"))
		buf := make([]byte, 256)
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte("250-mail.local\r\n250 STARTTLS\r\n"))
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte("220 Go ahead\r\nINJECTED-PLAINTEXT\r\n"))
	}()
	sInj, _ := ParseTargets([]string{"smtp://127.0.0.1:" + strconv.Itoa(lnInj.Addr().(*net.TCPAddr).Port)}, "", false)
	obsInj, err := ProbeSMTPStartTLS(context.Background(), sInj[0])
	if err == nil || obsInj.ModeObserved != "unexpected_pipelined_bytes" {
		t.Fatalf("expected unexpected_pipelined_bytes rejection, got obs=%+v err=%v", obsInj, err)
	}

	// 3. IMAP * PREAUTH -> preauth_unavailable (NOT declined!)
	lnPre, _ := net.Listen("tcp", "127.0.0.1:0")
	defer lnPre.Close()
	go func() {
		c, aErr := lnPre.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte("* PREAUTH Logged in as user\r\n"))
	}()
	sPre, _ := ParseTargets([]string{"imap://127.0.0.1:" + strconv.Itoa(lnPre.Addr().(*net.TCPAddr).Port)}, "", false)
	obsPre, err := ProbeIMAPStartTLS(context.Background(), sPre[0])
	if err != nil || obsPre.ModeObserved != "preauth_unavailable" {
		t.Fatalf("expected preauth_unavailable on * PREAUTH, got obs=%+v err=%v", obsPre, err)
	}

	// 4. IMAP STARTTLS success
	lnIMAP, _ := net.Listen("tcp", "127.0.0.1:0")
	defer lnIMAP.Close()
	go func() {
		c, aErr := lnIMAP.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte("* OK IMAP4rev1 ready\r\n"))
		buf := make([]byte, 256)
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte("* CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED\r\nA001 OK completed\r\n"))
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte("A002 OK Begin TLS\r\n"))
		tc := tls.Server(c, srvTLS)
		_ = tc.Handshake()
	}()
	sIMAP, _ := ParseTargets([]string{"imap://127.0.0.1:" + strconv.Itoa(lnIMAP.Addr().(*net.TCPAddr).Port)}, "", false)
	obsIMAP, err := ProbeIMAPStartTLS(context.Background(), sIMAP[0])
	if err != nil || obsIMAP.ModeObserved != "starttls" || !obsIMAP.IsHybridMLKEM {
		t.Fatalf("expected IMAP STARTTLS hybrid ML-KEM, got obs=%+v err=%v", obsIMAP, err)
	}

	// 5. Redis Direct TLS (rediss://) MUST NOT send HTTP ALPN (Codex P2-13)
	var seenALPN []string
	redisTLS := makeTestServerTLSConfig(t, nil)
	redisTLS.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
		seenALPN = append([]string(nil), chi.SupportedProtos...)
		return redisTLS, nil
	}
	lnRedis, _ := tls.Listen("tcp", "127.0.0.1:0", redisTLS)
	defer lnRedis.Close()
	go func() {
		c, aErr := lnRedis.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		_ = c.(*tls.Conn).Handshake()
	}()
	sRedis, err := ParseTargets([]string{"rediss://127.0.0.1:" + strconv.Itoa(lnRedis.Addr().(*net.TCPAddr).Port)}, "", false)
	if err != nil {
		t.Fatal(err)
	}
	obsRedis, err := ProbeLocalTLS(context.Background(), sRedis[0])
	if err != nil || !obsRedis.IsHybridMLKEM {
		t.Fatalf("expected rediss:// hybrid ML-KEM, got obs=%+v err=%v", obsRedis, err)
	}
	if len(seenALPN) != 0 {
		t.Fatalf("rediss:// MUST NOT advertise HTTP ALPN protocols, saw %v (%s)", seenALPN, strings.Join(seenALPN, ","))
	}
}
