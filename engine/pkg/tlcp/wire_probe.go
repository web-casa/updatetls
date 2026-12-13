package tlcp

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// buildTLCPClientHello constructs a minimal, spec-compliant GB/T 38636 TLCP 1.1 (0x0101)
// ClientHello offering standard SM2/SM4/SM3 cipher suites plus SNI (RFC 6066).
func buildTLCPClientHello(serverName string) []byte {
	var body []byte
	// client_version = 0x0101 (TLCP 1.1)
	body = append(body, 0x01, 0x01)

	// 32-byte random (4-byte unix time + 28 random bytes)
	rnd := make([]byte, 32)
	binary.BigEndian.PutUint32(rnd[0:4], uint32(time.Now().Unix()))
	_, _ = rand.Read(rnd[4:])
	body = append(body, rnd...)

	// session_id length = 0
	body = append(body, 0x00)

	// cipher_suites: ECC_SM4_GCM_SM3 (0xe051), ECC_SM4_CBC_SM3 (0xe013),
	//                ECDHE_SM4_GCM_SM3 (0xe053), ECDHE_SM4_CBC_SM3 (0xe011)
	suites := []uint16{0xe051, 0xe013, 0xe053, 0xe011}
	body = append(body, byte((len(suites)*2)>>8), byte(len(suites)*2))
	for _, s := range suites {
		body = append(body, byte(s>>8), byte(s))
	}

	// compression_methods: 1 byte, null (0x00)
	body = append(body, 0x01, 0x00)

	// Optional SNI extension for virtual-hosted TLCP servers
	if serverName != "" && net.ParseIP(serverName) == nil && len(serverName) <= 253 {
		sn := []byte(serverName)
		// server_name list entry: type(0x00) + len(2) + host
		entryLen := 1 + 2 + len(sn)
		extDataLen := 2 + entryLen
		extsLen := 2 + 2 + extDataLen
		body = append(body, byte(extsLen>>8), byte(extsLen))
		body = append(body, 0x00, 0x00) // extension_type: server_name (0)
		body = append(body, byte(extDataLen>>8), byte(extDataLen))
		body = append(body, byte(entryLen>>8), byte(entryLen))
		body = append(body, 0x00) // host_name
		body = append(body, byte(len(sn)>>8), byte(len(sn)))
		body = append(body, sn...)
	}

	// Handshake header: type=1 (ClientHello) + uint24 length
	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	// TLS/TLCP Record header: ContentType=22 (Handshake), Version=0x0101, uint16 length
	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1] = 0x01
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

// ProbeTLCPWire sends a read-only GB/T 38636 TLCP 1.1 ClientHello over TCP and parses the
// server's ServerHello record without requiring CGO or external C libraries.
func ProbeTLCPWire(ctx context.Context, dialHost string, serverName string, port int) TLCPObservation {
	return ProbeTLCPWireWithOptions(ctx, ProbeOptions{
		DialHost:   dialHost,
		ServerName: serverName,
		Port:       port,
		Mode:       ModeTLCP,
	})
}

// ProbeTLCPWireWithOptions performs the pure-Go TLCP 1.1 wire probe honoring PinnedIP and separated SNI.
func ProbeTLCPWireWithOptions(ctx context.Context, opts ProbeOptions) TLCPObservation {
	dialHost := opts.DialHost
	if opts.PinnedIP.IsValid() {
		dialHost = opts.PinnedIP.String()
	}
	sni, verifyName, _ := ResolveSNIAndVerify(opts)
	addr := net.JoinHostPort(dialHost, strconv.Itoa(opts.Port))
	base := TLCPObservation{
		Schema:       "updatetls.tlcp.v1",
		Mode:         ModeTLCP,
		Target:       addr,
		Host:         verifyName,
		Port:         opts.Port,
		AdapterMode:  "wire-probe-pure-go",
		StrictVerify: opts.StrictVerify,
	}

	// Enforce the earlier of ctx.Deadline() and the 4s adapter bound on ALL TCP I/O (Codex P1-2)
	deadline := time.Now().Add(4 * time.Second)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	d := &net.Dialer{Deadline: deadline}
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		base.Status = "probe_failed"
		base.HandshakeMs = time.Since(start).Milliseconds()
		base.Error = err.Error()
		base.Summary = fmt.Sprintf("TCP connection to %s failed: %v", addr, err)
		return base
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)
	// Ensure context cancellation without a short deadline interrupts blocking I/O immediately (Codex P2-6)
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	ch := buildTLCPClientHello(sni)
	if _, err := conn.Write(ch); err != nil {
		base.Status = "probe_failed"
		base.HandshakeMs = time.Since(start).Milliseconds()
		base.Error = err.Error()
		base.Summary = fmt.Sprintf("Failed to send TLCP 1.1 ClientHello to %s: %v", addr, err)
		return base
	}

	// Read first TLS/TLCP record header (5 bytes)
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		base.HandshakeMs = time.Since(start).Milliseconds()
		base.Error = err.Error()
		var ne net.Error
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || (errors.As(err, &ne) && ne.Timeout()) {
			base.Status = "probe_failed"
			base.Summary = fmt.Sprintf("Timed out or canceled awaiting TLCP record from %s (%v).", addr, err)
		} else {
			base.Status = "not_tlcp"
			base.Summary = fmt.Sprintf("Peer %s closed or did not return a TLCP record (%v).", addr, err)
		}
		return base
	}

	recType := hdr[0]
	recVer := binary.BigEndian.Uint16(hdr[1:3])
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen <= 0 || recLen > 16384+2048 {
		base.Status = "not_tlcp"
		base.HandshakeMs = time.Since(start).Milliseconds()
		base.Summary = fmt.Sprintf("Peer %s returned non-TLCP record (type=0x%02x, ver=0x%04x, len=%d).", addr, recType, recVer, recLen)
		return base
	}

	payload := make([]byte, recLen)
	if _, err := io.ReadFull(conn, payload); err != nil {
		base.Status = "probe_failed"
		base.HandshakeMs = time.Since(start).Milliseconds()
		base.Error = err.Error()
		base.Summary = fmt.Sprintf("Truncated response record from %s: %v", addr, err)
		return base
	}
	base.HandshakeMs = time.Since(start).Milliseconds()

	// Alert record (21) -> peer rejected TLCP 1.1 ClientHello
	if recType == 21 && len(payload) >= 2 {
		base.Status = "not_tlcp"
		base.ProtocolVersion = fmt.Sprintf("0x%04x", recVer)
		base.Summary = fmt.Sprintf("Peer %s rejected TLCP 1.1 ClientHello with TLS Alert (level=%d, desc=%d).", addr, payload[0], payload[1])
		return base
	}

	if recType != 22 || len(payload) < 42 || payload[0] != 2 {
		base.Status = "not_tlcp"
		base.ProtocolVersion = fmt.Sprintf("0x%04x", recVer)
		base.Summary = fmt.Sprintf("Peer %s did not return a TLCP ServerHello (recordType=0x%02x, version=0x%04x).", addr, recType, recVer)
		return base
	}

	// Validate ServerHello handshake message length strictly before reading version & cipher (Codex P1-3)
	// Handshake header: payload[0]=2 (ServerHello), [1..4]=uint24 hsLen
	// Minimum valid ServerHello body = 2(ver) + 32(random) + 1(sessIDLen) + 2(cipher) + 1(comp) = 38 bytes
	hsLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	if hsLen < 38 || 4+hsLen > len(payload) {
		base.Status = "probe_failed"
		base.Summary = fmt.Sprintf("Malformed or fragmented ServerHello from %s (declared hsLen=%d, recordLen=%d).", addr, hsLen, len(payload))
		return base
	}
	serverVer := binary.BigEndian.Uint16(payload[4:6])
	sessIDLen := int(payload[38])
	cipherOff := 39 + sessIDLen
	if cipherOff+3 > 4+hsLen {
		base.Status = "probe_failed"
		base.Summary = fmt.Sprintf("Malformed ServerHello from %s (cipher/compression extends past declared hsLen=%d).", addr, hsLen)
		return base
	}
	chosenCipher := binary.BigEndian.Uint16(payload[cipherOff : cipherOff+2])
	base.CipherSuiteHex = fmt.Sprintf("0x%04x", chosenCipher)
	base.CipherSuite = cipherName(chosenCipher)

	if serverVer != TLCPVersion11 {
		base.Status = "not_tlcp"
		base.ProtocolVersion = fmt.Sprintf("0x%04x", serverVer)
		base.Summary = fmt.Sprintf("Peer %s responded with version 0x%04x (not TLCP 1.1 0x0101).", addr, serverVer)
		return base
	}

	// Opportunistically check if a Certificate handshake message (dual-cert: signing + encryption)
	// follows in the same record or the next record (strictly bounded by deadline).
	certCount := countCertsInHandshakeStream(payload, conn, deadline)

	base.Status = "tlcp_server_hello_observed"
	base.ProtocolVersion = "TLCP 1.1 (0x0101)"
	base.DualCertCount = certCount
	base.Summary = fmt.Sprintf(
		"Observed live GB/T 38636 TLCP 1.1 (0x0101) ServerHello on %s selecting %s (%s) in %dms (certs observed: %d). Build with CGO/Tongsuo (`scripts/build-tongsuo.sh`) for full SM2 dual-certificate handshake verification.",
		addr, base.CipherSuite, base.CipherSuiteHex, base.HandshakeMs, certCount,
	)
	return base
}

func countCertsInHandshakeStream(firstRecordPayload []byte, conn net.Conn, maxDeadline time.Time) int {
	// Walk handshake messages inside firstRecordPayload first
	checkBuf := func(buf []byte) int {
		pos := 0
		for pos+4 <= len(buf) {
			hsType := buf[pos]
			hsLen := int(buf[pos+1])<<16 | int(buf[pos+2])<<8 | int(buf[pos+3])
			pos += 4
			if pos+hsLen > len(buf) {
				break
			}
			if hsType == 11 && hsLen >= 3 { // Certificate message
				return parseCertListCount(buf[pos : pos+hsLen])
			}
			pos += hsLen
		}
		return 0
	}

	if n := checkBuf(firstRecordPayload); n > 0 {
		return n
	}

	// Read up to 1 follow-up record bounded by min(now+400ms, maxDeadline)
	certDeadline := time.Now().Add(400 * time.Millisecond)
	if maxDeadline.Before(certDeadline) {
		certDeadline = maxDeadline
	}
	if time.Until(certDeadline) <= 0 {
		return 0
	}
	_ = conn.SetReadDeadline(certDeadline)
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(conn, hdr); err != nil || hdr[0] != 22 {
		return 0
	}
	rLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if rLen <= 0 || rLen > 16384+2048 {
		return 0
	}
	next := make([]byte, rLen)
	if _, err := io.ReadFull(conn, next); err != nil {
		return 0
	}
	return checkBuf(next)
}

func parseCertListCount(certMsg []byte) int {
	if len(certMsg) < 3 {
		return 0
	}
	totalLen := int(certMsg[0])<<16 | int(certMsg[1])<<8 | int(certMsg[2])
	pos := 3
	end := 3 + totalLen
	if end > len(certMsg) {
		end = len(certMsg)
	}
	count := 0
	for pos+3 <= end {
		cLen := int(certMsg[pos])<<16 | int(certMsg[pos+1])<<8 | int(certMsg[pos+2])
		pos += 3
		if cLen <= 0 || pos+cLen > end {
			break
		}
		count++
		pos += cLen
	}
	return count
}
