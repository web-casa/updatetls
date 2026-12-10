package wire

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"time"
)

// LocalTLSObservation captures a single local/loopback TLS handshake observation.
type LocalTLSObservation struct {
	Addr             string `json:"addr"`
	SNI              string `json:"sni,omitempty"`
	Version          string `json:"version"`
	CipherSuite      string `json:"cipherSuite"`
	NegotiatedGroup  string `json:"negotiatedGroup"`
	IsHybridMLKEM    bool   `json:"isHybridMlKem"`
	ALPN             string `json:"alpn,omitempty"`
	CertVerifyStatus string `json:"certVerifyStatus"` // "verified" | "unverified" | "not_attempted"
	CertVerifyError  string   `json:"certVerifyError,omitempty"`
	LeafSubject      string   `json:"leafSubject,omitempty"`
	HandshakeMs      int64    `json:"handshakeMs"`
	PeerCertDERs     [][]byte `json:"-"`
}

// TLSVersionString maps Go tls version uint16 constants to human-readable labels.
func TLSVersionString(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS10:
		return "TLSv1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// CurveName maps Go 1.27 tls.CurveID values to canonical names and hybrid ML-KEM indicator.
func CurveName(c tls.CurveID) (string, bool) {
	switch c {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768", true
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768", true
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024", true
	case tls.MLKEM1024:
		return "MLKEM1024", true
	case tls.X25519:
		return "X25519", false
	case tls.CurveP256:
		return "secp256r1 (P-256)", false
	case tls.CurveP384:
		return "secp384r1 (P-384)", false
	case tls.CurveP521:
		return "secp521r1 (P-521)", false
	case 0:
		return "Unknown / Not Reported", false
	default:
		return fmt.Sprintf("0x%04x", uint16(c)), false
	}
}

// ProbeLocalTLS performs a bounded Go 1.27 TLS handshake against a local/explicit endpoint.
// It never invents a default "localhost" SNI for IP literals, and independently reports
// certificate verification status without silently turning unverified handshakes into authenticated proof.
func ProbeLocalTLS(ctx context.Context, spec TargetSpec) (*LocalTLSObservation, error) {
	start := time.Now()
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", spec.Addr)
	if err != nil {
		return nil, fmt.Errorf("TLS dial failed: %w", err)
	}
	defer rawConn.Close()

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(5 * time.Second)
	}
	_ = rawConn.SetDeadline(deadline)

	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS13,
		ServerName:         spec.SNI,
		NextProtos:         []string{"h2", "http/1.1"},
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
		return nil, fmt.Errorf("TLS handshake failed: %w", err)
	}
	defer tlsConn.Close()

	cs := tlsConn.ConnectionState()
	group, isHybrid := CurveName(cs.CurveID)
	verifyStatus, verifyErr, leafSubj := verifyPeerChain(cs.PeerCertificates, spec.SNI)

	ders := make([][]byte, 0, len(cs.PeerCertificates))
	for _, c := range cs.PeerCertificates {
		if c != nil && len(c.Raw) > 0 {
			ders = append(ders, c.Raw)
		}
	}

	return &LocalTLSObservation{
		Addr:             spec.Addr,
		SNI:              spec.SNI,
		Version:          TLSVersionString(cs.Version),
		CipherSuite:      tls.CipherSuiteName(cs.CipherSuite),
		NegotiatedGroup:  group,
		IsHybridMLKEM:    isHybrid,
		ALPN:             cs.NegotiatedProtocol,
		CertVerifyStatus: verifyStatus,
		CertVerifyError:  verifyErr,
		LeafSubject:      leafSubj,
		HandshakeMs:      time.Since(start).Milliseconds(),
		PeerCertDERs:     ders,
	}, nil
}
