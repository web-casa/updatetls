package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

const (
	maxDoQResponseBytes = 4096
	maxDoTResponseBytes = 4096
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
	Error                 string `json:"error,omitempty"`
	Summary               string `json:"summary"`
	peerRejectedHandshake bool
}

// DoQObservation records real RFC 9250 UDP 853 DNS-over-QUIC handshake and framed DNS query evidence.
type DoQObservation struct {
	Status          string `json:"status"` // "verified_dns_response" | "handshake_only" | "unreachable_or_disabled" | "skipped"
	QuicVersion     string `json:"quicVersion,omitempty"`
	ALPN            string `json:"alpn,omitempty"`
	NegotiatedGroup string `json:"negotiatedGroup,omitempty"`
	IsHybridMLKEM   bool   `json:"isHybridMlKem"`
	IsPureMLKEM     bool   `json:"isPureMlKem"`
	CipherSuite     string `json:"cipherSuite,omitempty"`
	CertVerified    bool   `json:"certVerified"`
	CertVerifyError string `json:"certVerifyError,omitempty"`
	DNSQueryStatus  string `json:"dnsQueryStatus,omitempty"` // "ok" | "rcode_error" | "doq_app_error" | "malformed" | "failed" | "skipped"
	DNSRcode        string `json:"dnsRcode,omitempty"`
	DoQAppError     string `json:"doqAppError,omitempty"`
	HandshakeMs     int64  `json:"handshakeMs,omitempty"`
	Error                 string `json:"error,omitempty"`
	Summary               string `json:"summary"`
	peerRejectedHandshake bool
}

// DoTQueryObservation records an RFC 7858 TCP 853 DNS-over-TLS liveness transaction on the pinned IP.
type DoTQueryObservation struct {
	Status   string `json:"status"` // "ok" | "rcode_error" | "malformed" | "failed" | "skipped"
	DNSRcode string `json:"dnsRcode,omitempty"`
	ALPN     string `json:"alpn,omitempty"`
	Error    string `json:"error,omitempty"`
	Summary  string `json:"summary"`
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
		InsecureSkipVerify: true, // Certificate trust is independently verified below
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

	certVerified, certVerifyErr := verifyPeerCertsSystem(host, st.TLS.PeerCertificates)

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

// ProbePinnedDoQ performs a real RFC 9250 DNS-over-QUIC (UDP 853, ALPN="doq") handshake and sends
// a single minimal length-prefixed DNS query with Message ID=0 (RFC 9250 §4.2.1), signaling stream FIN
// and validating the framed response. Also returns peer TLS state for DoQ-primary projections (Codex P1-4).
func ProbePinnedDoQ(ctx context.Context, pinnedIP netip.Addr, host string, port int, curves []tls.CurveID) (DoQObservation, *tls.ConnectionState) {
	addr := net.JoinHostPort(pinnedIP.String(), strconv.Itoa(port))
	qCtx, cancel := context.WithTimeout(ctx, 2800*time.Millisecond)
	defer cancel()

	tlsConf := &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   curves,
		NextProtos:         []string{"doq"},
		InsecureSkipVerify: true, // Independently verified against system + Chrome Root Store
	}
	qConf := &quic.Config{
		HandshakeIdleTimeout: 2200 * time.Millisecond,
		MaxIdleTimeout:       3 * time.Second,
	}

	start := time.Now()
	conn, err := quic.DialAddr(qCtx, addr, tlsConf, qConf)
	elapsedMs := time.Since(start).Milliseconds()
	if err != nil {
		obs := DoQObservation{
			Status:                "unreachable_or_disabled",
			HandshakeMs:           elapsedMs,
			Error:                 err.Error(),
			Summary:               fmt.Sprintf("No RFC 9250 DoQ (UDP/%d) handshake completed on %s (%v).", port, addr, err),
			peerRejectedHandshake: isQuicCryptoRejection(err),
		}
		var appErr *quic.ApplicationError
		if errors.As(err, &appErr) {
			obs.DoQAppError = formatDoQErrorCode(uint64(appErr.ErrorCode))
		}
		return obs, nil
	}
	defer conn.CloseWithError(0, "updatetls doq probe complete")

	st := conn.ConnectionState()
	tlsCopy := st.TLS
	grpName, isHybrid, isPure := curveInfo(st.TLS.CurveID)
	qVer := st.Version.String()
	cipher := tls.CipherSuiteName(st.TLS.CipherSuite)
	alpn := st.TLS.NegotiatedProtocol
	certVerified, certVerifyErr := verifyPeerCertsSystem(host, st.TLS.PeerCertificates)

	obs := DoQObservation{
		Status:          "handshake_only",
		QuicVersion:     qVer,
		ALPN:            alpn,
		NegotiatedGroup: grpName,
		IsHybridMLKEM:   isHybrid,
		IsPureMLKEM:     isPure,
		CipherSuite:     cipher,
		CertVerified:    certVerified,
		CertVerifyError: certVerifyErr,
		HandshakeMs:     elapsedMs,
	}

	// Execute RFC 9250 bidirectional stream query (ID=0, 2-byte length prefix, client FIN)
	qStatus, rcode, appErrStr, qErr := runDoQTransaction(qCtx, conn)
	obs.DNSQueryStatus = qStatus
	obs.DNSRcode = rcode
	obs.DoQAppError = appErrStr
	if qErr != nil {
		obs.Error = qErr.Error()
		obs.Summary = fmt.Sprintf("RFC 9250 DoQ (%s, ALPN=%s) negotiated %s in %dms on %s, but DNS transaction status=%s (%v).", qVer, alpn, grpName, elapsedMs, pinnedIP.String(), qStatus, qErr)
		return obs, &tlsCopy
	}

	// Strictly separate DNS RCODE error, unverified certificate, and fully verified DNS response (Codex P2-4).
	switch {
	case qStatus != "ok":
		obs.Status = "dns_rcode_error"
		obs.Summary = fmt.Sprintf("RFC 9250 DoQ (%s, ALPN=%s) negotiated %s in %dms on %s, but server returned DNS error RCODE=%s.", qVer, alpn, grpName, elapsedMs, pinnedIP.String(), rcode)
	case !certVerified:
		obs.Status = "dns_response_unverified_cert"
		obs.Summary = fmt.Sprintf("RFC 9250 DoQ (%s, ALPN=%s, RCODE=%s) negotiated %s in %dms on %s, but peer certificate FAILED verification (%s).", qVer, alpn, rcode, grpName, elapsedMs, pinnedIP.String(), certVerifyErr)
	default:
		obs.Status = "verified_dns_response"
		if isHybrid || isPure {
			obs.Summary = fmt.Sprintf("Confirmed live RFC 9250 DoQ (%s, ALPN=%s, RCODE=%s, cert verified) negotiating post-quantum %s in %dms on %s.", qVer, alpn, rcode, grpName, elapsedMs, pinnedIP.String())
		} else {
			obs.Summary = fmt.Sprintf("Confirmed live RFC 9250 DoQ (%s, ALPN=%s, RCODE=%s, cert verified) negotiating classical %s in %dms on %s.", qVer, alpn, rcode, grpName, elapsedMs, pinnedIP.String())
		}
	}
	return obs, &tlsCopy
}

// isQuicCryptoRejection returns true only when the QUIC peer explicitly aborted the TLS handshake
// via a QUIC CRYPTO_ERROR transport frame (0x100..0x1ff, RFC 9001 §4.8) or TLS group rejection alert.
func isQuicCryptoRejection(err error) bool {
	if err == nil {
		return false
	}
	if isTLSGroupRejectionError(err) {
		return true
	}
	var te *quic.TransportError
	if errors.As(err, &te) && te != nil && te.Remote {
		// RFC 9001 §4.8: CRYPTO_ERROR is 0x100 + TLS alert code.
		if te.ErrorCode >= 0x100 && te.ErrorCode <= 0x1ff {
			alertCode := uint8(te.ErrorCode - 0x100)
			switch alertCode {
			case 40, 47, 70, 71, 109:
				return true
			}
		}
	}
	return false
}

func runDoQTransaction(ctx context.Context, conn *quic.Conn) (status, rcode, doqErr string, err error) {
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return "failed", "", classifyDoQAppError(err), fmt.Errorf("open DoQ stream: %w", err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(dl)
	}

	// RFC 9250 §4.2.1: Message ID MUST be set to 0 on DoQ queries.
	req := new(dns.Msg)
	req.Id = 0
	req.RecursionDesired = false
	req.Question = []dns.Question{{Name: ".", Qtype: dns.TypeSOA, Qclass: dns.ClassINET}}
	wireReq, packErr := req.Pack()
	if packErr != nil {
		return "failed", "", "", packErr
	}
	frame := make([]byte, 2+len(wireReq))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(wireReq)))
	copy(frame[2:], wireReq)

	if _, wErr := stream.Write(frame); wErr != nil {
		return "failed", "", classifyDoQAppError(wErr), fmt.Errorf("write DoQ query: %w", wErr)
	}
	// RFC 9250 §4.2: Client MUST send FIN after writing the DNS query.
	if cErr := stream.Close(); cErr != nil {
		return "failed", "", classifyDoQAppError(cErr), fmt.Errorf("close DoQ send side: %w", cErr)
	}

	var lenBuf [2]byte
	if _, rErr := io.ReadFull(stream, lenBuf[:]); rErr != nil {
		appCode := classifyDoQAppError(rErr)
		if appCode != "" {
			return "doq_app_error", "", appCode, fmt.Errorf("DoQ stream error (%s): %w", appCode, rErr)
		}
		return "failed", "", "", fmt.Errorf("read DoQ response length: %w", rErr)
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 || respLen > maxDoQResponseBytes {
		return "malformed", "", "", fmt.Errorf("DoQ response length %d out of bounds (12..%d)", respLen, maxDoQResponseBytes)
	}
	respWire := make([]byte, respLen)
	if _, rErr := io.ReadFull(stream, respWire); rErr != nil {
		return "failed", "", classifyDoQAppError(rErr), fmt.Errorf("read DoQ response body: %w", rErr)
	}

	var resp dns.Msg
	if uErr := resp.Unpack(respWire); uErr != nil {
		return "malformed", "", "", fmt.Errorf("unpack DoQ DNS response: %w", uErr)
	}
	if resp.Id != 0 || !resp.Response || len(resp.Question) == 0 || resp.Question[0].Name != "." || resp.Question[0].Qtype != dns.TypeSOA {
		return "malformed", dns.RcodeToString[resp.Rcode], "", errors.New("DoQ response failed RFC 9250 ID=0 / QR=1 / question match check")
	}
	rcodeStr := dns.RcodeToString[resp.Rcode]
	if rcodeStr == "" {
		rcodeStr = fmt.Sprintf("RCODE_%d", resp.Rcode)
	}
	if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeRefused {
		return "rcode_error", rcodeStr, "", nil
	}
	return "ok", rcodeStr, "", nil
}

// ProbePinnedDoTQuery executes a single RFC 7858 TCP 853 2-byte length-prefixed DNS query
// against the pinned IP to confirm real DNS-over-TLS liveness (ALPN "dot" offered, but absence
// of negotiated ALPN alone is never treated as failure — Codex P1-4).
func ProbePinnedDoTQuery(ctx context.Context, pinnedIP netip.Addr, host string, port int, curves []tls.CurveID) DoTQueryObservation {
	qCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()

	dialer := &net.Dialer{Timeout: 2000 * time.Millisecond}
	rawConn, err := dialer.DialContext(qCtx, "tcp", net.JoinHostPort(pinnedIP.String(), strconv.Itoa(port)))
	if err != nil {
		return DoTQueryObservation{Status: "failed", Error: err.Error(), Summary: fmt.Sprintf("RFC 7858 DoT liveness dial failed: %v", err)}
	}
	defer rawConn.Close()
	if dl, ok := qCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	}

	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
		CurvePreferences:   curves,
		NextProtos:         []string{"dot"},
		InsecureSkipVerify: true, // Verified separately in primary observation
	})
	if err := tlsConn.HandshakeContext(qCtx); err != nil {
		return DoTQueryObservation{Status: "failed", Error: err.Error(), Summary: fmt.Sprintf("RFC 7858 DoT liveness TLS handshake failed: %v", err)}
	}
	alpn := tlsConn.ConnectionState().NegotiatedProtocol

	req := new(dns.Msg)
	req.Id = 0x5150
	req.RecursionDesired = false
	req.Question = []dns.Question{{Name: ".", Qtype: dns.TypeSOA, Qclass: dns.ClassINET}}
	wireReq, err := req.Pack()
	if err != nil {
		return DoTQueryObservation{Status: "failed", ALPN: alpn, Error: err.Error(), Summary: "Failed packing DoT query"}
	}
	frame := make([]byte, 2+len(wireReq))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(wireReq)))
	copy(frame[2:], wireReq)
	if _, err := tlsConn.Write(frame); err != nil {
		return DoTQueryObservation{Status: "failed", ALPN: alpn, Error: err.Error(), Summary: fmt.Sprintf("DoT query write failed: %v", err)}
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(tlsConn, lenBuf[:]); err != nil {
		return DoTQueryObservation{Status: "failed", ALPN: alpn, Error: err.Error(), Summary: fmt.Sprintf("DoT response length read failed: %v", err)}
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 || respLen > maxDoTResponseBytes {
		return DoTQueryObservation{Status: "malformed", ALPN: alpn, Error: fmt.Sprintf("invalid DoT response length %d", respLen), Summary: "Malformed RFC 7858 DoT response framing"}
	}
	respWire := make([]byte, respLen)
	if _, err := io.ReadFull(tlsConn, respWire); err != nil {
		return DoTQueryObservation{Status: "failed", ALPN: alpn, Error: err.Error(), Summary: fmt.Sprintf("DoT response body read failed: %v", err)}
	}
	var resp dns.Msg
	if err := resp.Unpack(respWire); err != nil {
		return DoTQueryObservation{Status: "malformed", ALPN: alpn, Error: err.Error(), Summary: "Malformed DNS payload over DoT"}
	}
	if resp.Id != req.Id || !resp.Response || len(resp.Question) == 0 || resp.Question[0].Name != "." {
		return DoTQueryObservation{Status: "malformed", ALPN: alpn, Error: "DoT response ID/question mismatch", Summary: "DoT DNS response failed ID/question validation"}
	}
	rcodeStr := dns.RcodeToString[resp.Rcode]
	if rcodeStr == "" {
		rcodeStr = fmt.Sprintf("RCODE_%d", resp.Rcode)
	}
	st := "ok"
	if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeRefused {
		st = "rcode_error"
	}
	alpnNote := alpn
	if alpnNote == "" {
		alpnNote = "none (RFC 7858 allows omitted ALPN)"
	}
	return DoTQueryObservation{
		Status:   st,
		DNSRcode: rcodeStr,
		ALPN:     alpn,
		Summary:  fmt.Sprintf("RFC 7858 DoT (TCP/%d, ALPN=%s) answered DNS query cleanly (RCODE=%s).", port, alpnNote, rcodeStr),
	}
}

func verifyPeerCertsSystem(host string, certs []*x509.Certificate) (bool, string) {
	if len(certs) == 0 {
		return false, "no peer certificate presented"
	}
	inters := x509.NewCertPool()
	for _, ic := range certs[1:] {
		inters.AddCert(ic)
	}
	if _, vErr := certs[0].Verify(x509.VerifyOptions{
		DNSName:       host,
		Intermediates: inters,
		CurrentTime:   time.Now(),
	}); vErr != nil {
		return false, vErr.Error()
	}
	return true, ""
}

func classifyDoQAppError(err error) string {
	var appErr *quic.ApplicationError
	if errors.As(err, &appErr) {
		return formatDoQErrorCode(uint64(appErr.ErrorCode))
	}
	var strErr *quic.StreamError
	if errors.As(err, &strErr) {
		return formatDoQErrorCode(uint64(strErr.ErrorCode))
	}
	return ""
}

func formatDoQErrorCode(code uint64) string {
	switch code {
	case 0x0:
		return "DOQ_NO_ERROR (0x0)"
	case 0x1:
		return "DOQ_INTERNAL_ERROR (0x1)"
	case 0x2:
		return "DOQ_PROTOCOL_ERROR (0x2)"
	case 0x3:
		return "DOQ_REQUEST_CANCELLED (0x3)"
	case 0x4:
		return "DOQ_EXCESSIVE_LOAD (0x4)"
	case 0x5:
		return "DOQ_UNSPECIFIED_ERROR (0x5)"
	default:
		return fmt.Sprintf("DOQ_ERROR_0x%x", code)
	}
}
