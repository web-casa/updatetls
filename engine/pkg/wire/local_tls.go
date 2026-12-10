package wire

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// LocalTLSObservation captures a single local/loopback TLS handshake observation.
type LocalTLSObservation struct {
	Addr             string   `json:"addr"`
	SNI              string   `json:"sni,omitempty"`
	Version          string   `json:"version"`
	CipherSuite      string   `json:"cipherSuite"`
	NegotiatedGroup  string   `json:"negotiatedGroup"`
	IsHybridMLKEM    bool     `json:"isHybridMlKem"`
	ALPN             string   `json:"alpn,omitempty"`
	CertVerifyStatus string   `json:"certVerifyStatus"` // "verified" | "unverified" | "not_attempted"
	CertVerifyError  string   `json:"certVerifyError,omitempty"`
	LeafSubject      string   `json:"leafSubject,omitempty"`
	HandshakeMs      int64    `json:"handshakeMs"`
	PeerCertDERs     [][]byte `json:"-"`
	TLSSCTs          [][]byte `json:"-"`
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

func hybridCurvePreferences() []tls.CurveID {
	return []tls.CurveID{
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.SecP384r1MLKEM1024,
		tls.X25519,
		tls.CurveP256,
	}
}

// ResolvePinnedTarget resolves spec.Host and enforces the loopback gate on EVERY resolved IP
// (preventing DNS rebinding or /etc/hosts bypasses) before returning the validated numeric IP.
func ResolvePinnedTarget(ctx context.Context, spec TargetSpec) (netip.Addr, int, error) {
	host := spec.Host
	port := spec.Port
	if host == "" && spec.Addr != "" {
		if h, pStr, err := net.SplitHostPort(spec.Addr); err == nil {
			host = h
			if p, pErr := strconv.Atoi(pStr); pErr == nil {
				port = p
			}
		}
	}
	var targetIP netip.Addr
	if parsed, err := netip.ParseAddr(host); err == nil {
		unmapped := parsed.Unmap()
		if !spec.AllowNonLoopback && !unmapped.IsLoopback() {
			return netip.Addr{}, 0, fmt.Errorf("resolved target %s is non-loopback (pass --allow-non-loopback to opt in)", unmapped)
		}
		targetIP = unmapped
	} else {
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return netip.Addr{}, 0, fmt.Errorf("failed resolving target host %q: %w", host, err)
		}
		for _, ip := range ips {
			u := ip.Unmap()
			if !spec.AllowNonLoopback && !u.IsLoopback() {
				return netip.Addr{}, 0, fmt.Errorf("target %q resolved to non-loopback IP %s (pass --allow-non-loopback to opt in)", host, u)
			}
			if !targetIP.IsValid() {
				targetIP = u
			}
		}
	}
	return targetIP, port, nil
}

// DialPinnedAddr dials a previously validated numeric IP directly under ctx's deadline.
func DialPinnedAddr(ctx context.Context, ip netip.Addr, port int) (net.Conn, error) {
	if !ip.IsValid() {
		return nil, fmt.Errorf("invalid pinned target IP")
	}
	dialAddr := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	return dialer.DialContext(ctx, "tcp", dialAddr)
}

// dialPinnedTarget resolves spec.Host, enforces the loopback gate on the ACTUAL resolved IP(s)
// (preventing DNS rebinding or /etc/hosts bypasses), and dials the pinned IP directly (Codex P1-6).
func dialPinnedTarget(ctx context.Context, spec TargetSpec) (net.Conn, error) {
	targetIP, port, err := ResolvePinnedTarget(ctx, spec)
	if err != nil {
		return nil, err
	}
	return DialPinnedAddr(ctx, targetIP, port)
}

// buildTargetTLSConfig separates TLS SNI (never sending raw IP literals as SNI) from
// certificate verification name (allowing IP SAN verification in strict mode — Codex P1-6).
func buildTargetTLSConfig(spec TargetSpec, nextProtos []string) (*tls.Config, string) {
	sni := spec.SNI
	if _, err := netip.ParseAddr(sni); err == nil {
		sni = "" // RFC 6066 forbids IP literals in TLS SNI extension
	}
	verifyName := spec.SNI
	if verifyName == "" {
		verifyName = spec.Host
	}

	strict := spec.VerifyMode == "strict"
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS13,
		ServerName:         sni,
		NextProtos:         nextProtos,
		InsecureSkipVerify: true, // Always run explicit verification below so IP SANs & diagnostic status stay uniform
		CurvePreferences:   hybridCurvePreferences(),
	}
	if strict {
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			status, errStr, _ := verifyPeerChain(cs.PeerCertificates, verifyName)
			if status != "verified" {
				return fmt.Errorf("strict certificate verification failed for %q: %s", verifyName, errStr)
			}
			return nil
		}
	}
	return cfg, verifyName
}

func extractPeerDERs(certs []*x509.Certificate) [][]byte {
	ders := make([][]byte, 0, len(certs))
	for _, c := range certs {
		if c != nil && len(c.Raw) > 0 {
			ders = append(ders, c.Raw)
		}
	}
	return ders
}

// ProbeLocalTLS performs a bounded Go 1.27 TLS handshake against a local/explicit endpoint.
// Sends HTTP ALPN ("h2", "http/1.1") strictly for https:// targets, never for tls:// or rediss:// (Codex P2-13).
func ProbeLocalTLS(ctx context.Context, spec TargetSpec) (*LocalTLSObservation, error) {
	start := time.Now()
	rawConn, err := dialPinnedTarget(ctx, spec)
	if err != nil {
		return nil, fmt.Errorf("TLS dial failed: %w", err)
	}
	defer rawConn.Close()

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(5 * time.Second)
	}
	_ = rawConn.SetDeadline(deadline)

	var nextProtos []string
	if spec.Scheme == "https" {
		nextProtos = []string{"h2", "http/1.1"}
	}
	cfg, verifyName := buildTargetTLSConfig(spec, nextProtos)

	tlsConn := tls.Client(rawConn, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("TLS handshake failed: %w", err)
	}
	defer tlsConn.Close()

	cs := tlsConn.ConnectionState()
	group, isHybrid := CurveName(cs.CurveID)
	verifyStatus, verifyErr, leafSubj := verifyPeerChain(cs.PeerCertificates, verifyName)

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
		PeerCertDERs:     extractPeerDERs(cs.PeerCertificates),
		TLSSCTs:          cs.SignedCertificateTimestamps,
	}, nil
}
