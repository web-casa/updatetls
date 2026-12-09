package wire

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

// Standard 8-byte PostgreSQL SSLRequest message: length=8, code=80877103 (1234.5679).
var pgSSLRequestMsg = []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}

// PostgresTLSObservation captures PostgreSQL TLS capability across SSLRequest and PG 17+ Direct ALPN modes.
type PostgresTLSObservation struct {
	Addr             string   `json:"addr"`
	SNI              string   `json:"sni,omitempty"`
	ModeRequested    string   `json:"modeRequested"`
	ModeObserved     string   `json:"modeObserved"` // "sslrequest" | "direct_alpn" | "declined" | "error"
	ResponseByte     string   `json:"responseByte,omitempty"`
	TLSVersion       string   `json:"tlsVersion,omitempty"`
	CipherSuite      string   `json:"cipherSuite,omitempty"`
	NegotiatedGroup  string   `json:"negotiatedGroup,omitempty"`
	IsHybridMLKEM    bool     `json:"isHybridMlKem"`
	ALPN             string   `json:"alpn,omitempty"`
	CertVerifyStatus string   `json:"certVerifyStatus"` // "verified" | "unverified" | "not_attempted"
	CertVerifyError  string   `json:"certVerifyError,omitempty"`
	LeafSubject      string   `json:"leafSubject,omitempty"`
	DurationMs       int64    `json:"durationMs"`
	ServerError      string   `json:"serverError,omitempty"`
}

// ProbePostgresTLS probes a PostgreSQL endpoint using SSLRequest, PG 17+ Direct TLS (ALPN "postgresql"),
// or bounded auto mode (opening a fresh TCP connection for the second attempt). Never sends credentials.
func ProbePostgresTLS(ctx context.Context, spec TargetSpec) (*PostgresTLSObservation, error) {
	mode := spec.PGMode
	if mode == "" {
		mode = "sslrequest"
	}

	switch mode {
	case "sslrequest":
		return probePGSSLRequest(ctx, spec, mode)
	case "direct":
		return probePGDirectALPN(ctx, spec, mode)
	case "auto":
		obs, err := probePGSSLRequest(ctx, spec, mode)
		if err == nil && obs.ModeObserved == "sslrequest" {
			return obs, nil
		}
		// Open a brand new connection for PG 17+ Direct TLS ALPN fallback
		directObs, directErr := probePGDirectALPN(ctx, spec, mode)
		if directErr == nil && directObs.ModeObserved == "direct_alpn" {
			return directObs, nil
		}
		if obs != nil && obs.ModeObserved == "declined" {
			return obs, nil
		}
		if err != nil {
			return nil, fmt.Errorf("sslrequest failed (%v); direct ALPN fallback failed (%v)", err, directErr)
		}
		return obs, err
	default:
		return nil, fmt.Errorf("unsupported postgres mode %q", mode)
	}
}

func probePGSSLRequest(ctx context.Context, spec TargetSpec, reqMode string) (*PostgresTLSObservation, error) {
	start := time.Now()
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", spec.Addr)
	if err != nil {
		return nil, fmt.Errorf("postgres dial failed: %w", err)
	}
	defer rawConn.Close()

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(5 * time.Second)
	}
	_ = rawConn.SetDeadline(deadline)

	obs := &PostgresTLSObservation{
		Addr:             spec.Addr,
		SNI:              spec.SNI,
		ModeRequested:    reqMode,
		ModeObserved:     "error",
		CertVerifyStatus: "not_attempted",
	}

	if _, err := rawConn.Write(pgSSLRequestMsg); err != nil {
		return nil, fmt.Errorf("failed writing SSLRequest: %w", err)
	}

	var resp [1]byte
	if _, err := io.ReadFull(rawConn, resp[:]); err != nil {
		return nil, fmt.Errorf("failed reading SSLRequest 1-byte response: %w", err)
	}
	obs.ResponseByte = string(resp[:])

	switch resp[0] {
	case 'N':
		obs.ModeObserved = "declined"
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, nil
	case 'E':
		// Frame PostgreSQL ErrorResponse properly: 4-byte big-endian length (includes the 4 length bytes)
		var lenHdr [4]byte
		if _, lErr := io.ReadFull(rawConn, lenHdr[:]); lErr == nil {
			msgLen := binary.BigEndian.Uint32(lenHdr[:])
			if msgLen > 4 {
				bodyLen := msgLen - 4
				if bodyLen > 256 {
					bodyLen = 256
				}
				errBuf := make([]byte, bodyLen)
				n, _ := io.ReadFull(rawConn, errBuf)
				obs.ServerError = sanitizePrintable(errBuf[:n])
			}
		}
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("server returned PostgreSQL ErrorResponse to SSLRequest: %s", obs.ServerError)
	case 'S':
		// Upgrade in-place with Go 1.27 hybrid ML-KEM TLS 1.3
		if err := completeLocalTLSHandshake(ctx, rawConn, spec, nil, obs); err != nil {
			obs.DurationMs = time.Since(start).Milliseconds()
			return obs, err
		}
		obs.ModeObserved = "sslrequest"
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, nil
	default:
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("unexpected byte 0x%02x in response to PostgreSQL SSLRequest", resp[0])
	}
}

func probePGDirectALPN(ctx context.Context, spec TargetSpec, reqMode string) (*PostgresTLSObservation, error) {
	start := time.Now()
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", spec.Addr)
	if err != nil {
		return nil, fmt.Errorf("postgres direct TLS dial failed: %w", err)
	}
	defer rawConn.Close()

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(5 * time.Second)
	}
	_ = rawConn.SetDeadline(deadline)

	obs := &PostgresTLSObservation{
		Addr:             spec.Addr,
		SNI:              spec.SNI,
		ModeRequested:    reqMode,
		ModeObserved:     "error",
		CertVerifyStatus: "not_attempted",
	}

	// PostgreSQL 17+ Direct TLS requires ALPN "postgresql"
	if err := completeLocalTLSHandshake(ctx, rawConn, spec, []string{"postgresql"}, obs); err != nil {
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, err
	}
	if obs.ALPN != "postgresql" {
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("direct TLS handshake succeeded but server did not negotiate required ALPN 'postgresql' (got %q)", obs.ALPN)
	}
	obs.ModeObserved = "direct_alpn"
	obs.DurationMs = time.Since(start).Milliseconds()
	return obs, nil
}

func completeLocalTLSHandshake(ctx context.Context, rawConn net.Conn, spec TargetSpec, nextProtos []string, obs *PostgresTLSObservation) error {
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS13,
		ServerName:         spec.SNI,
		NextProtos:         nextProtos,
		InsecureSkipVerify: spec.VerifyMode != "strict",
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.X25519,
			tls.CurveP256,
		},
	}

	tlsConn := tls.Client(rawConn, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("postgres TLS handshake failed: %w", err)
	}
	defer tlsConn.Close()

	cs := tlsConn.ConnectionState()
	obs.TLSVersion = TLSVersionString(cs.Version)
	obs.CipherSuite = tls.CipherSuiteName(cs.CipherSuite)
	obs.NegotiatedGroup, obs.IsHybridMLKEM = CurveName(cs.CurveID)
	obs.ALPN = cs.NegotiatedProtocol
	obs.CertVerifyStatus, obs.CertVerifyError, obs.LeafSubject = verifyPeerChain(cs.PeerCertificates, spec.SNI)
	return nil
}

func verifyPeerChain(certs []*x509.Certificate, sni string) (status, errStr, leafSubj string) {
	if len(certs) == 0 {
		return "not_attempted", "no peer certificates presented", ""
	}
	leafSubj = certs[0].Subject.String()
	if sni == "" {
		return "not_attempted", "no SNI provided for hostname verification (diagnostic mode)", leafSubj
	}
	intermediates := x509.NewCertPool()
	for i := 1; i < len(certs); i++ {
		intermediates.AddCert(certs[i])
	}
	_, err := certs[0].Verify(x509.VerifyOptions{
		DNSName:       sni,
		Intermediates: intermediates,
		CurrentTime:   time.Now(),
	})
	if err != nil {
		return "unverified", err.Error(), leafSubj
	}
	return "verified", "", leafSubj
}

func sanitizePrintable(b []byte) string {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c >= 32 && c <= 126 {
			out = append(out, c)
		} else {
			out = append(out, ' ')
		}
	}
	return string(out)
}
