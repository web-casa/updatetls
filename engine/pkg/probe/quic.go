package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/quic-go/quic-go"
)

// HTTP3QuicObservation records real UDP HTTP/3 QUIC TLS 1.3 handshake evidence against the pinned IP.
type HTTP3QuicObservation struct {
	Status          string `json:"status"` // "negotiated" | "unreachable_or_disabled" | "skipped"
	QuicVersion     string `json:"quicVersion,omitempty"`
	ALPN            string `json:"alpn,omitempty"`
	NegotiatedGroup string `json:"negotiatedGroup,omitempty"`
	IsHybridMLKEM   bool   `json:"isHybridMlKem"`
	IsPureMLKEM     bool   `json:"isPureMlKem"`
	CipherSuite     string `json:"cipherSuite,omitempty"`
	CertVerified    bool   `json:"certVerified"`
	CertVerifyError string `json:"certVerifyError,omitempty"`
	HandshakeMs     int64  `json:"handshakeMs,omitempty"`
	Error           string `json:"error,omitempty"`
	Summary         string `json:"summary"`
}

// ProbePinnedHTTP3Quic performs a bounded real UDP QUIC (HTTP/3) handshake against the already
// SSRF-validated pinned IP (zero DNS re-resolution) and reads the actual TLS 1.3 CurveID negotiated over QUIC.
func ProbePinnedHTTP3Quic(ctx context.Context, pinnedIP netip.Addr, host string, port int, curves []tls.CurveID) HTTP3QuicObservation {
	addr := net.JoinHostPort(pinnedIP.String(), strconv.Itoa(port))
	qCtx, cancel := context.WithTimeout(ctx, 2800*time.Millisecond)
	defer cancel()

	tlsConf := &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   curves,
		NextProtos:         []string{"h3"},
		InsecureSkipVerify: true, // Certificate trust is independently verified against Chrome Root Store & system pool in ScanPublicHost
	}
	qConf := &quic.Config{
		HandshakeIdleTimeout: 2500 * time.Millisecond,
		MaxIdleTimeout:       3 * time.Second,
	}

	start := time.Now()
	conn, err := quic.DialAddr(qCtx, addr, tlsConf, qConf)
	elapsedMs := time.Since(start).Milliseconds()
	if err != nil {
		return HTTP3QuicObservation{
			Status:      "unreachable_or_disabled",
			HandshakeMs: elapsedMs,
			Error:       err.Error(),
			Summary:     fmt.Sprintf("No UDP HTTP/3 QUIC handshake completed on %s (%v). Target may not serve HTTP/3 or UDP/%d may be firewalled.", addr, err, port),
		}
	}
	st := conn.ConnectionState()
	_ = conn.CloseWithError(0, "updatetls probe complete")

	grpName, isHybrid, isPure := curveInfo(st.TLS.CurveID)
	qVer := st.Version.String()
	cipher := tls.CipherSuiteName(st.TLS.CipherSuite)
	alpn := st.TLS.NegotiatedProtocol

	// Independently verify the UDP QUIC peer certificate against the system root store (Codex P2-2:
	// UDP/443 can terminate at a different service/certificate than TCP/443).
	certVerified := false
	certVerifyErr := ""
	if len(st.TLS.PeerCertificates) > 0 {
		inters := x509.NewCertPool()
		for _, ic := range st.TLS.PeerCertificates[1:] {
			inters.AddCert(ic)
		}
		if _, vErr := st.TLS.PeerCertificates[0].Verify(x509.VerifyOptions{
			DNSName:       host,
			Intermediates: inters,
			CurrentTime:   time.Now(),
		}); vErr == nil {
			certVerified = true
		} else {
			certVerifyErr = vErr.Error()
		}
	} else {
		certVerifyErr = "no peer certificate presented over QUIC"
	}

	var summary string
	if !certVerified {
		summary = fmt.Sprintf("UDP HTTP/3 (%s, ALPN=%s) negotiated %s in %dms on %s, but QUIC peer certificate FAILED verification (%s).", qVer, alpn, grpName, elapsedMs, pinnedIP.String(), certVerifyErr)
	} else if isHybrid || isPure {
		summary = fmt.Sprintf("Confirmed live UDP HTTP/3 (%s, ALPN=%s, cert verified) negotiating post-quantum %s in %dms on %s.", qVer, alpn, grpName, elapsedMs, pinnedIP.String())
	} else {
		summary = fmt.Sprintf("Confirmed live UDP HTTP/3 (%s, ALPN=%s, cert verified), but QUIC handshake negotiated classical %s in %dms on %s.", qVer, alpn, grpName, elapsedMs, pinnedIP.String())
	}

	return HTTP3QuicObservation{
		Status:          "negotiated",
		QuicVersion:     qVer,
		ALPN:            alpn,
		NegotiatedGroup: grpName,
		IsHybridMLKEM:   isHybrid,
		IsPureMLKEM:     isPure,
		CipherSuite:     cipher,
		CertVerified:    certVerified,
		CertVerifyError: certVerifyErr,
		HandshakeMs:     elapsedMs,
		Summary:         summary,
	}
}
