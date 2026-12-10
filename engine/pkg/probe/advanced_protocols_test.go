package probe

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

func generateTestTLSCert(t *testing.T, cn string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func TestSanitizePublicTargetWithProtocolAndSSRF(t *testing.T) {
	validCases := []struct {
		rawHost  string
		rawProto string
		wantHost string
		wantPort int
		wantKind string
	}{
		{"example.com", "", "example.com", 443, "https"},
		{"example.com:8443", "", "example.com", 8443, "https"},
		{"dns.google", "dot", "dns.google", 853, "dot"},
		{"dns.google", "doq", "dns.google", 853, "doq"},
		{"dns.google:853", "doq", "dns.google", 853, "doq"},
		{"mail.example.com", "smtps", "mail.example.com", 465, "smtps"},
		{"mail.example.com", "smtp-starttls", "mail.example.com", 587, "smtp-starttls"},
		{"mail.example.com:587", "", "mail.example.com", 587, "smtp-starttls"},
		{"mail.example.com", "imaps", "mail.example.com", 993, "imaps"},
		{"mail.example.com", "imap-starttls", "mail.example.com", 143, "imap-starttls"},
		{"mail.example.com:143", "", "mail.example.com", 143, "imap-starttls"},
		{"mail.example.com", "pop3s", "mail.example.com", 995, "pop3s"},
	}
	for _, tc := range validCases {
		h, p, k, err := SanitizePublicTargetWithProtocol(tc.rawHost, tc.rawProto)
		if err != nil {
			t.Fatalf("expected valid (%q, %q), got err: %v", tc.rawHost, tc.rawProto, err)
		}
		if h != tc.wantHost || p != tc.wantPort || k != tc.wantKind {
			t.Fatalf("(%q, %q) => (%s, %d, %s), want (%s, %d, %s)", tc.rawHost, tc.rawProto, h, p, k, tc.wantHost, tc.wantPort, tc.wantKind)
		}
	}

	invalidCases := []struct {
		rawHost  string
		rawProto string
	}{
		{"example.com:443", "dot"},
		{"example.com:443", "doq"},
		{"example.com:465", "smtp-starttls"},
		{"example.com:993", "imap-starttls"},
		{"example.com", "ssh"},
		{"example.com", "postgres"},
		{"example.com:22", ""},
		{"example.com:25", ""},
		{"example.com:5432", ""},
		{"example.com:3306", ""},
		{"example.com:6379", ""},
		{"127.0.0.1", "https"},
		{"internal.local", "https"},
	}
	for _, tc := range invalidCases {
		if _, _, _, err := SanitizePublicTargetWithProtocol(tc.rawHost, tc.rawProto); err == nil {
			t.Fatalf("expected error for invalid (%q, %q)", tc.rawHost, tc.rawProto)
		}
	}

	// Codex P1-2: 16 valid public IPs + 17th private IP MUST fail closed (validated BEFORE slicing)
	var mixed []netip.Addr
	for i := 1; i <= 16; i++ {
		mixed = append(mixed, netip.MustParseAddr(fmt.Sprintf("1.1.1.%d", i)))
	}
	mixed = append(mixed, netip.MustParseAddr("10.0.0.1"))
	if _, _, _, _, _, err := ValidateAndPartitionPublicIPs(mixed); err == nil {
		t.Fatal("expected ValidateAndPartitionPublicIPs to reject 17th private IP")
	}

	// Oversized answer set (>64) MUST fail closed
	var tooMany []netip.Addr
	for i := 1; i <= 65; i++ {
		tooMany = append(tooMany, netip.MustParseAddr(fmt.Sprintf("1.1.2.%d", i)))
	}
	if _, _, _, _, _, err := ValidateAndPartitionPublicIPs(tooMany); err == nil {
		t.Fatal("expected ValidateAndPartitionPublicIPs to reject >64 IPs")
	}

	// Scoped IPv6 MUST fail closed
	scoped := []netip.Addr{netip.MustParseAddr("2606:4700:4700::1111%eth0")}
	if _, _, _, _, _, err := ValidateAndPartitionPublicIPs(scoped); err == nil {
		t.Fatal("expected ValidateAndPartitionPublicIPs to reject scoped IPv6")
	}

	// Valid dual-stack partitioning
	dual := []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("1.0.0.1"),
		netip.MustParseAddr("2606:4700:4700::1111"),
	}
	prim, sec, v4c, v6c, all, err := ValidateAndPartitionPublicIPs(dual)
	if err != nil {
		t.Fatalf("expected valid dual-stack, got err: %v", err)
	}
	if prim.String() != "1.1.1.1" || sec == nil || sec.String() != "2606:4700:4700::1111" || v4c != 2 || v6c != 1 || len(all) != 3 {
		t.Fatalf("unexpected dual-stack partition: prim=%v sec=%v v4=%d v6=%d all=%v", prim, sec, v4c, v6c, all)
	}
}

func TestPublicStartTLSSMTPAndIMAP(t *testing.T) {
	cert := generateTestTLSCert(t, "mail.test.example")
	srvTLS := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}

	// 1. Healthy SMTP STARTTLS
	startSMTP := func(injectExtra bool, advertiseStartTLS bool) (int, func()) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen smtp: %v", err)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
					br := bufio.NewReader(conn)
					_, _ = io.WriteString(conn, "220 mail.test.example ESMTP ready\r\n")
					line, err := br.ReadString('\n')
					if err != nil || !strings.HasPrefix(strings.ToUpper(line), "EHLO") {
						return
					}
					if !advertiseStartTLS {
						_, _ = io.WriteString(conn, "250-mail.test.example\r\n250 PIPELINING\r\n")
						return
					}
					_, _ = io.WriteString(conn, "250-mail.test.example\r\n250 STARTTLS\r\n")
					line, err = br.ReadString('\n')
					if err != nil || !strings.HasPrefix(strings.ToUpper(line), "STARTTLS") {
						return
					}
					if injectExtra {
						_, _ = io.WriteString(conn, "220 Ready to start TLS\r\n500 INJECTED_PRE_TLS_BYTES\r\n")
						time.Sleep(50 * time.Millisecond)
						return
					}
					_, _ = io.WriteString(conn, "220 Ready to start TLS\r\n")
					tc := tls.Server(conn, srvTLS)
					if err := tc.Handshake(); err != nil {
						return
					}
					buf := make([]byte, 32)
					_, _ = tc.Read(buf)
					_ = tc.Close()
				}(c)
			}
		}()
		return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
	}

	portOK, closeOK := startSMTP(false, true)
	defer closeOK()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, wire, _, _, _, stObs, err := dialPinnedProtocolTLS(ctx, netip.MustParseAddr("127.0.0.1"), "mail.test.example", portOK, "smtp-starttls", []tls.CurveID{tls.X25519MLKEM768, tls.X25519})
	if err != nil {
		t.Fatalf("SMTP STARTTLS failed: %v", err)
	}
	if st.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("expected X25519MLKEM768 over SMTP STARTTLS, got %v", st.CurveID)
	}
	if stObs == nil || !stObs.StartTLSAdvertised || !stObs.Upgraded || stObs.UnexpectedPreTLSBytesObserved {
		t.Fatalf("unexpected SMTP StartTLSObservation: %+v", stObs)
	}
	if wire.ClientHelloRecordBytes == 0 {
		t.Fatal("expected non-zero ClientHelloRecordBytes after STARTTLS upgrade")
	}

	// 2. SMTP pre-TLS injected trailing bytes -> must abort & flag UnexpectedPreTLSBytesObserved
	portInj, closeInj := startSMTP(true, true)
	defer closeInj()
	_, _, _, _, _, injObs, injErr := dialPinnedProtocolTLS(ctx, netip.MustParseAddr("127.0.0.1"), "mail.test.example", portInj, "smtp-starttls", []tls.CurveID{tls.X25519})
	if injErr == nil {
		t.Fatal("expected error when extra plaintext bytes follow 220 Ready")
	}
	if injObs == nil || !injObs.UnexpectedPreTLSBytesObserved {
		t.Fatalf("expected UnexpectedPreTLSBytesObserved=true, got %+v", injObs)
	}

	// 3. SMTP without STARTTLS advertised
	portNo, closeNo := startSMTP(false, false)
	defer closeNo()
	_, _, _, _, _, noObs, noErr := dialPinnedProtocolTLS(ctx, netip.MustParseAddr("127.0.0.1"), "mail.test.example", portNo, "smtp-starttls", []tls.CurveID{tls.X25519})
	if noErr == nil || noObs == nil || noObs.StartTLSAdvertised {
		t.Fatalf("expected STARTTLS not advertised error, got err=%v obs=%+v", noErr, noObs)
	}

	// 4. Healthy IMAP STARTTLS
	imapLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen imap: %v", err)
	}
	defer imapLn.Close()
	go func() {
		for {
			c, err := imapLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
				br := bufio.NewReader(conn)
				_, _ = io.WriteString(conn, "* OK [CAPABILITY IMAP4rev1 STARTTLS] IMAP ready\r\n")
				_, _ = br.ReadString('\n') // a001 CAPABILITY
				_, _ = io.WriteString(conn, "* CAPABILITY IMAP4rev1 STARTTLS\r\na001 OK CAPABILITY completed\r\n")
				_, _ = br.ReadString('\n') // a002 STARTTLS
				_, _ = io.WriteString(conn, "a002 OK Begin TLS negotiation now\r\n")
				tc := tls.Server(conn, srvTLS)
				if err := tc.Handshake(); err != nil {
					return
				}
				buf := make([]byte, 32)
				_, _ = tc.Read(buf)
				_ = tc.Close()
			}(c)
		}
	}()
	imapPort := imapLn.Addr().(*net.TCPAddr).Port
	imapState, _, _, _, _, imapObs, err := dialPinnedProtocolTLS(ctx, netip.MustParseAddr("127.0.0.1"), "mail.test.example", imapPort, "imap-starttls", []tls.CurveID{tls.X25519MLKEM768, tls.X25519})
	if err != nil {
		t.Fatalf("IMAP STARTTLS failed: %v", err)
	}
	if imapState.CurveID != tls.X25519MLKEM768 || imapObs == nil || !imapObs.Upgraded {
		t.Fatalf("unexpected IMAP STARTTLS result: curve=%v obs=%+v", imapState.CurveID, imapObs)
	}
}

func TestLegacyTLSNegativeProbe(t *testing.T) {
	cert := generateTestTLSCert(t, "legacy.test.example")
	loopback := netip.MustParseAddr("127.0.0.1")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Modern TLS 1.3-only server -> explicit Alert 70 (protocol_version) => "rejected"
	modernLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("listen modern: %v", err)
	}
	defer modernLn.Close()
	go func() {
		for {
			c, err := modernLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()
	modernObs := ProbePinnedLegacyTLS(ctx, loopback, "legacy.test.example", modernLn.Addr().(*net.TCPAddr).Port, "https")
	if modernObs.OverallStatus != "peer_rejected_version" || modernObs.TLS10.Status != "rejected" || modernObs.TLS11.Status != "rejected" {
		t.Fatalf("expected peer_rejected_version, got %+v", modernObs)
	}

	// 2. Weak TLS 1.0/1.1 server -> "accepted"
	weakLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS11,
		CipherSuites: legacyCipherSuiteIDs(tls.VersionTLS10),
	})
	if err != nil {
		t.Fatalf("listen weak: %v", err)
	}
	defer weakLn.Close()
	go func() {
		for {
			c, err := weakLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()
	weakObs := ProbePinnedLegacyTLS(ctx, loopback, "legacy.test.example", weakLn.Addr().(*net.TCPAddr).Port, "https")
	if weakObs.OverallStatus != "legacy_protocol_accepted" || weakObs.TLS10.Status != "accepted" || weakObs.TLS11.Status != "accepted" {
		t.Fatalf("expected legacy_protocol_accepted, got %+v", weakObs)
	}

	// 3. Immediate EOF server -> "inconclusive" (NEVER falsely marked rejected)
	eofLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen eof: %v", err)
	}
	defer eofLn.Close()
	go func() {
		for {
			c, err := eofLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	eofObs := ProbePinnedLegacyTLS(ctx, loopback, "legacy.test.example", eofLn.Addr().(*net.TCPAddr).Port, "https")
	if eofObs.OverallStatus != "inconclusive" || eofObs.TLS10.Status != "inconclusive" {
		t.Fatalf("expected inconclusive on EOF, got %+v", eofObs)
	}
}

func TestDoQAndDoTLiveProbe(t *testing.T) {
	cert := generateTestTLSCert(t, "dns.test.example")
	loopback := netip.MustParseAddr("127.0.0.1")

	// 1. Local RFC 9250 DoQ (QUIC ALPN="doq") server asserting ID==0
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer udpConn.Close()
	doqPort := udpConn.LocalAddr().(*net.UDPAddr).Port

	qLn, err := quic.Listen(udpConn, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		NextProtos:       []string{"doq"},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}, nil)
	if err != nil {
		t.Fatalf("quic listen: %v", err)
	}
	defer qLn.Close()

	go func() {
		for {
			conn, err := qLn.Accept(context.Background())
			if err != nil {
				return
			}
			go func(qc *quic.Conn) {
				defer qc.CloseWithError(0, "done")
				stream, err := qc.AcceptStream(context.Background())
				if err != nil {
					return
				}
				var lb [2]byte
				if _, err := io.ReadFull(stream, lb[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(lb[:]))
				payload := make([]byte, n)
				if _, err := io.ReadFull(stream, payload); err != nil {
					return
				}
				var req dns.Msg
				if err := req.Unpack(payload); err != nil || req.Id != 0 {
					stream.CancelWrite(0x2) // DOQ_PROTOCOL_ERROR
					return
				}
				resp := new(dns.Msg)
				resp.SetReply(&req)
				resp.Id = 0 // RFC 9250 requires ID=0
				wire, _ := resp.Pack()
				frame := make([]byte, 2+len(wire))
				binary.BigEndian.PutUint16(frame[:2], uint16(len(wire)))
				copy(frame[2:], wire)
				_, _ = stream.Write(frame)
				_ = stream.Close()
				// Wait for client to finish reading and close connection cleanly before tearing down QUIC session
				select {
				case <-qc.Context().Done():
				case <-time.After(2 * time.Second):
				}
			}(conn)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	doqObs, tlsSt := ProbePinnedDoQ(ctx, loopback, "dns.test.example", doqPort, []tls.CurveID{tls.X25519MLKEM768, tls.X25519})
	// Self-signed test cert must yield dns_response_unverified_cert (NEVER verified_dns_response — Codex P2-4)
	if doqObs.Status != "dns_response_unverified_cert" || !doqObs.IsHybridMLKEM || doqObs.DNSQueryStatus != "ok" || doqObs.DNSRcode != "NOERROR" || tlsSt == nil {
		t.Fatalf("unexpected DoQ observation: %+v tls=%v", doqObs, tlsSt != nil)
	}

	// Verify DoQ-primary scanPinnedPublicHostWithOptions projection (Codex P1-4)
	fullObs, err := scanPinnedPublicHostWithOptions(ctx, "dns.test.example", doqPort, "doq", loopback, nil, 1, 0, []string{"127.0.0.1"}, "127.0.0.1:1")
	if err != nil {
		t.Fatalf("DoQ primary scan failed: %v", err)
	}
	if fullObs.ProtocolKind != "doq" || !fullObs.TLS.IsHybridMLKEM || fullObs.DoQ == nil || fullObs.LegacyTLS == nil || fullObs.LegacyTLS.OverallStatus != "skipped" {
		t.Fatalf("unexpected DoQ primary scan projection: proto=%s hyb=%v doq=%+v legacy=%+v", fullObs.ProtocolKind, fullObs.TLS.IsHybridMLKEM, fullObs.DoQ, fullObs.LegacyTLS)
	}

	// 2. Local RFC 7858 DoT TCP server (intentionally omitting ALPN negotiation to verify tolerance)
	dotLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	})
	if err != nil {
		t.Fatalf("listen dot: %v", err)
	}
	defer dotLn.Close()
	go func() {
		for {
			c, err := dotLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lb [2]byte
				if _, err := io.ReadFull(conn, lb[:]); err != nil {
					return
				}
				body := make([]byte, int(binary.BigEndian.Uint16(lb[:])))
				if _, err := io.ReadFull(conn, body); err != nil {
					return
				}
				var req dns.Msg
				if err := req.Unpack(body); err != nil {
					return
				}
				resp := new(dns.Msg)
				resp.SetReply(&req)
				wire, _ := resp.Pack()
				frame := make([]byte, 2+len(wire))
				binary.BigEndian.PutUint16(frame[:2], uint16(len(wire)))
				copy(frame[2:], wire)
				_, _ = conn.Write(frame)
			}(c)
		}
	}()
	dotObs := ProbePinnedDoTQuery(ctx, loopback, "dns.test.example", dotLn.Addr().(*net.TCPAddr).Port, []tls.CurveID{tls.X25519MLKEM768, tls.X25519})
	if dotObs.Status != "ok" || dotObs.DNSRcode != "NOERROR" {
		t.Fatalf("expected DoT query ok even without ALPN, got %+v", dotObs)
	}
}

func TestDNSSecurityRecordsMockServer(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock dns: %v", err)
	}
	resolverAddr := pc.LocalAddr().String()

	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.AuthenticatedData = true
		if len(r.Question) == 0 {
			_ = w.WriteMsg(m)
			return
		}
		q := r.Question[0]
		qname := strings.ToLower(q.Name)

		if strings.HasSuffix(qname, "bogus.example.") {
			m.Rcode = dns.RcodeServerFailure
			_ = w.WriteMsg(m)
			return
		}

		switch q.Qtype {
		case dns.TypeDS:
			if qname == "sub.example.com." {
				m.Answer = append(m.Answer, &dns.DS{
					Hdr:        dns.RR_Header{Name: q.Name, Rrtype: dns.TypeDS, Class: dns.ClassINET, Ttl: 300},
					KeyTag:     12345,
					Algorithm:  dns.ECDSAP256SHA256,
					DigestType: dns.SHA256,
					Digest:     strings.Repeat("ab", 32),
				})
			}
		case dns.TypeDNSKEY:
			if qname == "sub.example.com." {
				m.Answer = append(m.Answer, &dns.DNSKEY{
					Hdr:       dns.RR_Header{Name: q.Name, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300},
					Flags:     257,
					Protocol:  3,
					Algorithm: dns.RSASHA1, // Weak algorithm to verify detection
					PublicKey: "AQIDBA==",
				})
			}
		case dns.TypeHTTPS:
			if qname == "sub.example.com." {
				m.Answer = append(m.Answer,
					&dns.HTTPS{
						SVCB: dns.SVCB{
							Hdr:      dns.RR_Header{Name: q.Name, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 300},
							Priority: 0,
							Target:   "alias.example.com.",
						},
					},
					&dns.HTTPS{
						SVCB: dns.SVCB{
							Hdr:      dns.RR_Header{Name: q.Name, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 300},
							Priority: 1,
							Target:   ".",
							Value: []dns.SVCBKeyValue{
								&dns.SVCBAlpn{Alpn: []string{"h3", "h2"}},
								&dns.SVCBECHConfig{ECH: []byte{1, 2, 3, 4, 5, 6, 7, 8}},
							},
						},
					},
				)
			}
		case dns.TypeCAA:
			// Only present at parent domain example.com to test RFC 8659 bounded walk!
			if qname == "example.com." {
				m.Answer = append(m.Answer, &dns.CAA{
					Hdr:   dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCAA, Class: dns.ClassINET, Ttl: 300},
					Tag:   "issue",
					Value: "letsencrypt.org",
				})
			}
		case dns.TypeTLSA:
			if qname == "_443._tcp.sub.example.com." || qname == "_587._tcp.mail.example.com." {
				m.Answer = append(m.Answer, &dns.TLSA{
					Hdr:          dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTLSA, Class: dns.ClassINET, Ttl: 300},
					Usage:        3,
					Selector:     1,
					MatchingType: 1,
					Certificate:  strings.Repeat("cd", 32),
				})
			}
		case dns.TypeTXT:
			// Exact-host MTA-STS ONLY on _mta-sts.mail.example.com (NOT on _mta-sts.example.com)
			if qname == "_mta-sts.mail.example.com." {
				m.Answer = append(m.Answer, &dns.TXT{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300},
					Txt: []string{"v=STSv1; id=20261210T01"},
				})
			}
		}
		_ = w.WriteMsg(m)
	})

	srv := &dns.Server{PacketConn: pc, Handler: mux}
	go func() { _ = srv.ActivateAndServe() }()
	defer func() { _ = srv.Shutdown() }()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	// 1. HTTPS scan on sub.example.com
	obs := ProbeDNSSecurity(ctx, "sub.example.com", 443, "https", resolverAddr)
	if obs.Status != "ok" {
		t.Fatalf("expected DNS security ok, got %+v", obs)
	}
	if obs.DNSSEC.Status != "observed_ad_from_configured_resolver" || len(obs.DNSSEC.WeakAlgorithms) != 1 || obs.DNSSEC.WeakAlgorithms[0] != "RSASHA1" {
		t.Fatalf("unexpected DNSSEC observation: %+v", obs.DNSSEC)
	}
	if !obs.HTTPSSVCB.ECHPublished || len(obs.HTTPSSVCB.Records) != 2 || obs.HTTPSSVCB.Records[0].Mode != "alias" || obs.HTTPSSVCB.Records[1].Mode != "service" {
		t.Fatalf("unexpected HTTPS/SVCB observation: %+v", obs.HTTPSSVCB)
	}
	if obs.CAA.Status != "present" || obs.CAA.MatchedDomain != "example.com" || len(obs.CAA.Issue) != 1 || obs.CAA.Issue[0] != "letsencrypt.org" {
		t.Fatalf("expected CAA parent walk to find example.com, got %+v", obs.CAA)
	}
	if obs.DANETLSA.Status != "present" || len(obs.DANETLSA.Records) != 1 || obs.DANETLSA.Records[0].Usage != 3 {
		t.Fatalf("unexpected DANE TLSA observation: %+v", obs.DANETLSA)
	}
	if obs.MTASTS.Status != "skipped" {
		t.Fatalf("expected MTA-STS skipped for https, got %+v", obs.MTASTS)
	}

	// 2. Mail scan on mail.example.com (exact-host MTA-STS found) vs sub.mail.example.com (exact-host NOT found, no parent walk!)
	mailObs := ProbeDNSSecurity(ctx, "mail.example.com", 587, "smtp-starttls", resolverAddr)
	if mailObs.MTASTS.Status != "present" || mailObs.MTASTS.PolicyID != "20261210T01" {
		t.Fatalf("expected exact-host MTA-STS present, got %+v", mailObs.MTASTS)
	}
	subMailObs := ProbeDNSSecurity(ctx, "sub.mail.example.com", 587, "smtp-starttls", resolverAddr)
	if subMailObs.MTASTS.Status != "not_found" {
		t.Fatalf("expected exact-host MTA-STS not_found (no parent walk), got %+v", subMailObs.MTASTS)
	}

	// 3. SERVFAIL must report lookup_error (NEVER not_found — Codex P1-2)
	bogusObs := ProbeDNSSecurity(ctx, "dnssec.bogus.example", 443, "https", resolverAddr)
	if bogusObs.Status != "lookup_error" || bogusObs.DNSSEC.Status != "lookup_error" || bogusObs.CAA.Status != "lookup_error" {
		t.Fatalf("expected SERVFAIL to produce lookup_error, got %+v", bogusObs)
	}

	// 4. Deep subdomain (>5 labels above apex without CAA) must report CAA incomplete (NEVER not_found — Codex P2-3)
	deepObs := ProbeDNSSecurity(ctx, "a.b.c.d.e.f.nocaa.test", 443, "https", resolverAddr)
	if deepObs.CAA.Status != "incomplete" || deepObs.Status != "partial" {
		t.Fatalf("expected deep CAA walk cap to yield incomplete/partial, got status=%s caa=%+v", deepObs.Status, deepObs.CAA)
	}
}

func TestDualStackConsistencyAndDifference(t *testing.T) {
	v4 := netip.MustParseAddr("1.1.1.1")
	v6 := netip.MustParseAddr("2606:4700:4700::1111")

	certA := generateTestTLSCert(t, "dual.example.com")
	certB := generateTestTLSCert(t, "dual.example.com")
	x509A, _ := x509.ParseCertificate(certA.Certificate[0])
	x509B, _ := x509.ParseCertificate(certB.Certificate[0])

	pState := tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768, PeerCertificates: []*x509.Certificate{x509A}}
	sSame := tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768, PeerCertificates: []*x509.Certificate{x509A}}
	sDiff := tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519, PeerCertificates: []*x509.Certificate{x509B}}

	consistent := buildDualStackObservation(v4, pState, 12, &v6, 1, 1, &sSame, 15, nil, false)
	if consistent.Status != "dual_stack_consistent" || len(consistent.Differences) != 0 {
		t.Fatalf("expected dual_stack_consistent, got %+v", consistent)
	}

	diff := buildDualStackObservation(v4, pState, 12, &v6, 1, 1, &sDiff, 20, nil, false)
	if diff.Status != "dual_stack_different" || len(diff.Differences) < 2 {
		t.Fatalf("expected neutral dual_stack_different with differences, got %+v", diff)
	}

	unreach := buildDualStackObservation(v4, pState, 12, &v6, 1, 1, nil, 0, io.EOF, false)
	if unreach.Status != "dual_stack_secondary_unreachable" {
		t.Fatalf("expected dual_stack_secondary_unreachable, got %+v", unreach)
	}
}
