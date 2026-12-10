package wire

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"time"
)

const (
	mysqlMaxHandshakePacket = 4096

	mysqlCapLongPassword     uint32 = 0x00000001
	mysqlCapProtocol41       uint32 = 0x00000200
	mysqlCapSSL              uint32 = 0x00000800
	mysqlCapSecureConnection uint32 = 0x00008000
)

// MySQLTLSObservation captures a zero-credential MySQL / MariaDB Handshake v10 + SSLRequest TLS observation.
type MySQLTLSObservation struct {
	Addr             string   `json:"addr"`
	SNI              string   `json:"sni,omitempty"`
	ServerVersion    string   `json:"serverVersion,omitempty"`
	ModeObserved     string   `json:"modeObserved"` // "sslrequest" | "declined" | "server_error" | "unsupported_protocol" | "error"
	TLSVersion       string   `json:"tlsVersion,omitempty"`
	CipherSuite      string   `json:"cipherSuite,omitempty"`
	NegotiatedGroup  string   `json:"negotiatedGroup,omitempty"`
	IsHybridMLKEM    bool     `json:"isHybridMlKem"`
	CertVerifyStatus string   `json:"certVerifyStatus"`
	CertVerifyError  string   `json:"certVerifyError,omitempty"`
	LeafSubject      string   `json:"leafSubject,omitempty"`
	DurationMs       int64    `json:"durationMs"`
	ServerError      string   `json:"serverError,omitempty"`
	PeerCertDERs     [][]byte `json:"-"`
	TLSSCTs          [][]byte `json:"-"`
}

// ProbeMySQLTLS performs a zero-credential MySQL/MariaDB Handshake v10 + SSLRequest probe
// (intersecting client capabilities with server-advertised capabilities, upgrading in-place to
// Go 1.27 hybrid ML-KEM TLS, and closing cleanly immediately after TLS handshake — Codex P2-12).
func ProbeMySQLTLS(ctx context.Context, spec TargetSpec) (*MySQLTLSObservation, error) {
	start := time.Now()
	rawConn, err := dialPinnedTarget(ctx, spec)
	if err != nil {
		return nil, fmt.Errorf("mysql dial failed: %w", err)
	}
	defer rawConn.Close()

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(5 * time.Second)
	}
	_ = rawConn.SetDeadline(deadline)

	obs := &MySQLTLSObservation{
		Addr:             spec.Addr,
		SNI:              spec.SNI,
		ModeObserved:     "error",
		CertVerifyStatus: "not_attempted",
	}

	// Read 4-byte MySQL packet header: 3B little-endian length + 1B sequence ID
	var hdr [4]byte
	if _, err := io.ReadFull(rawConn, hdr[:]); err != nil {
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("failed reading MySQL handshake header: %w", err)
	}
	pktLen := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
	seqID := hdr[3]
	if seqID != 0 {
		obs.ModeObserved = "unsupported_protocol"
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("unexpected MySQL initial packet sequence %d (expected 0)", seqID)
	}
	if pktLen < 1 || pktLen > mysqlMaxHandshakePacket {
		obs.ModeObserved = "unsupported_protocol"
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("MySQL initial packet length %d out of safe bounds (1..%d)", pktLen, mysqlMaxHandshakePacket)
	}

	payload := make([]byte, pktLen)
	if _, err := io.ReadFull(rawConn, payload); err != nil {
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("failed reading MySQL handshake payload: %w", err)
	}

	// Handle ERR_Packet (0xff) explicitly without persisting untrusted server error prose/hostnames (Codex P1-4)
	if payload[0] == 0xff {
		obs.ModeObserved = "server_error"
		if len(payload) >= 3 {
			code := binary.LittleEndian.Uint16(payload[1:3])
			obs.ServerError = fmt.Sprintf("MySQL ERR %d (server rejected connection)", code)
		} else {
			obs.ServerError = "MySQL ERR_Packet (server rejected connection)"
		}
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("%s", obs.ServerError)
	}

	// Protocol version must be v10 (0x0a)
	if payload[0] != 0x0a {
		obs.ModeObserved = "unsupported_protocol"
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("unsupported MySQL handshake protocol version 0x%02x (expected 0x0a)", payload[0])
	}

	// Parse NUL-terminated server_version
	nulIdx := bytes.IndexByte(payload[1:], 0x00)
	if nulIdx < 0 {
		obs.ModeObserved = "unsupported_protocol"
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("malformed MySQL v10 greeting: missing NUL after server_version")
	}
	verBytes := payload[1 : 1+nulIdx]
	if len(verBytes) > 128 {
		verBytes = verBytes[:128]
	}
	obs.ServerVersion = sanitizePrintable(verBytes)

	// After server_version + NUL:
	//   4B connection_id + 8B auth_plugin_data_part_1 + 1B filler + 2B capability_flags_1 = 15 bytes minimum
	pos := 1 + nulIdx + 1
	if pos+15 > len(payload) {
		obs.ModeObserved = "unsupported_protocol"
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("truncated MySQL v10 greeting before capability_flags_1")
	}
	capLow := uint32(binary.LittleEndian.Uint16(payload[pos+13 : pos+15]))
	serverCaps := capLow
	// Optional extended block: 1B charset + 2B status_flags + 2B capability_flags_2
	if pos+20 <= len(payload) {
		capHigh := uint32(binary.LittleEndian.Uint16(payload[pos+18 : pos+20]))
		serverCaps |= capHigh << 16
	}

	if serverCaps&mysqlCapProtocol41 == 0 {
		obs.ModeObserved = "unsupported_protocol"
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("MySQL server does not advertise CLIENT_PROTOCOL_41")
	}
	if serverCaps&mysqlCapSSL == 0 {
		obs.ModeObserved = "declined"
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, nil
	}

	// Intersect desired SSLRequest flags with server-advertised capabilities (Codex P2-12)
	desiredCaps := mysqlCapLongPassword | mysqlCapProtocol41 | mysqlCapSSL | mysqlCapSecureConnection
	negotiatedCaps := (desiredCaps & serverCaps) | mysqlCapProtocol41 | mysqlCapSSL

	// Build 36-byte SSLRequest packet (4B header seq=1 + 32B payload)
	var sslReq [36]byte
	sslReq[0] = 32 // payload length = 32
	sslReq[1] = 0
	sslReq[2] = 0
	sslReq[3] = 1 // sequence ID = 1
	binary.LittleEndian.PutUint32(sslReq[4:8], negotiatedCaps)
	binary.LittleEndian.PutUint32(sslReq[8:12], 16*1024*1024) // max_packet_size = 16 MiB
	sslReq[12] = 0x2d                                        // utf8mb4_general_ci (widely supported MySQL 8/9 & MariaDB)
	// bytes 13..35 remain 23 zero filler bytes

	if _, err := rawConn.Write(sslReq[:]); err != nil {
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("failed writing MySQL SSLRequest: %w", err)
	}

	// Upgrade in-place to Go 1.27 hybrid ML-KEM TLS (no HTTP ALPN)
	cfg, verifyName := buildTargetTLSConfig(spec, nil)
	tlsConn := tls.Client(rawConn, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("MySQL TLS handshake failed after SSLRequest: %w", err)
	}
	defer tlsConn.Close()

	cs := tlsConn.ConnectionState()
	obs.ModeObserved = "sslrequest"
	obs.TLSVersion = TLSVersionString(cs.Version)
	obs.CipherSuite = tls.CipherSuiteName(cs.CipherSuite)
	obs.NegotiatedGroup, obs.IsHybridMLKEM = CurveName(cs.CurveID)
	obs.CertVerifyStatus, obs.CertVerifyError, obs.LeafSubject = verifyPeerChain(cs.PeerCertificates, verifyName)
	obs.PeerCertDERs = extractPeerDERs(cs.PeerCertificates)
	obs.TLSSCTs = cs.SignedCertificateTimestamps
	obs.DurationMs = time.Since(start).Milliseconds()
	return obs, nil
}
