package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"
)

// LegacyProtocolAttempt records the result of a bounded single-version TLS 1.0 or TLS 1.1 negative probe.
type LegacyProtocolAttempt struct {
	Status     string `json:"status"` // "accepted" | "rejected" | "inconclusive" | "skipped"
	Cipher     string `json:"cipher,omitempty"`
	ReasonCode string `json:"reasonCode,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

// LegacyTLSObservation reports explicit TLS 1.0 and TLS 1.1 negative-probe observations without
// overclaiming safety on generic handshake_failure alerts or timeouts (Codex P1-5).
type LegacyTLSObservation struct {
	OverallStatus      string                `json:"overallStatus"` // "legacy_protocol_accepted" | "peer_rejected_version" | "inconclusive" | "skipped"
	TLS10              LegacyProtocolAttempt `json:"tls10"`
	TLS11              LegacyProtocolAttempt `json:"tls11"`
	OfferedCipherCount int                   `json:"offeredCipherCount"`
	Caveat             string                `json:"caveat"`
	Summary            string                `json:"summary"`
}

func legacyCipherSuiteIDs(ver uint16) []uint16 {
	seen := make(map[uint16]bool)
	var out []uint16
	collect := func(list []*tls.CipherSuite) {
		for _, cs := range list {
			for _, sv := range cs.SupportedVersions {
				if sv == ver && !seen[cs.ID] {
					seen[cs.ID] = true
					out = append(out, cs.ID)
					break
				}
			}
		}
	}
	collect(tls.CipherSuites())
	collect(tls.InsecureCipherSuites())
	return out
}

// ProbePinnedLegacyTLS tests whether the pinned target accepts deprecated TLS 1.0 or TLS 1.1 handshakes.
// Only an explicit peer tls.AlertError(70) (protocol_version) counts as "rejected"; generic handshake_failure,
// timeouts, or resets are reported honestly as "inconclusive" with a reasonCode (Codex P1-5).
func ProbePinnedLegacyTLS(ctx context.Context, pinnedIP netip.Addr, host string, port int, protoKind string) LegacyTLSObservation {
	if protoKind == "doq" {
		sk := LegacyProtocolAttempt{Status: "skipped", ReasonCode: "quic_tls13_only", Detail: "QUIC/DoQ mandates TLS 1.3; TLS 1.0/1.1 is not applicable."}
		return LegacyTLSObservation{
			OverallStatus: "skipped",
			TLS10:         sk,
			TLS11:         sk,
			Caveat:        "RFC 9001 QUIC requires TLS 1.3.",
			Summary:       "Skipped TLS 1.0/1.1 probe (QUIC/DoQ supports TLS 1.3 only).",
		}
	}

	c10 := legacyCipherSuiteIDs(tls.VersionTLS10)
	c11 := legacyCipherSuiteIDs(tls.VersionTLS11)
	maxOffered := max(len(c10), len(c11))
	caveat := fmt.Sprintf("Diagnostic client offered %d Go 1.27 TLS 1.0/1.1 suites (includes TLS_ECDHE/RSA CBC/3DES where permitted by Go 1.27 crypto/tls; servers supporting only export/RC4/DH-anon suites may return handshake_failure and be classified as inconclusive).", maxOffered)

	a10 := attemptLegacyVersion(ctx, pinnedIP, host, port, protoKind, tls.VersionTLS10, c10)
	a11 := attemptLegacyVersion(ctx, pinnedIP, host, port, protoKind, tls.VersionTLS11, c11)

	obs := LegacyTLSObservation{
		TLS10:              a10,
		TLS11:              a11,
		OfferedCipherCount: maxOffered,
		Caveat:             caveat,
	}

	switch {
	case a10.Status == "accepted" || a11.Status == "accepted":
		obs.OverallStatus = "legacy_protocol_accepted"
		var bad []string
		if a10.Status == "accepted" {
			bad = append(bad, fmt.Sprintf("TLS 1.0 (%s)", a10.Cipher))
		}
		if a11.Status == "accepted" {
			bad = append(bad, fmt.Sprintf("TLS 1.1 (%s)", a11.Cipher))
		}
		obs.Summary = fmt.Sprintf("DEPRECATED legacy protocol accepted on %s:%d: %s. Disable TLS 1.0 and TLS 1.1 (RFC 8996).", pinnedIP.String(), port, joinStrings(bad, ", "))
	case a10.Status == "rejected" && a11.Status == "rejected":
		obs.OverallStatus = "peer_rejected_version"
		obs.Summary = fmt.Sprintf("Peer explicitly rejected both TLS 1.0 and TLS 1.1 with protocol_version alert (70) on %s:%d.", pinnedIP.String(), port)
	default:
		obs.OverallStatus = "inconclusive"
		obs.Summary = fmt.Sprintf("Legacy TLS 1.0 (%s/%s) and TLS 1.1 (%s/%s) did not complete; absence of protocol_version alert leaves rejection partially inconclusive for non-offered suites.", a10.Status, a10.ReasonCode, a11.Status, a11.ReasonCode)
	}
	return obs
}

func attemptLegacyVersion(ctx context.Context, pinnedIP netip.Addr, host string, port int, protoKind string, ver uint16, ciphers []uint16) LegacyProtocolAttempt {
	if len(ciphers) == 0 {
		return LegacyProtocolAttempt{Status: "inconclusive", ReasonCode: "client_no_legacy_ciphers", Detail: "Go runtime provided zero legacy cipher suites for this version."}
	}
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) < 600*time.Millisecond {
		return LegacyProtocolAttempt{Status: "skipped", ReasonCode: "deadline_budget_low", Detail: "Skipped due to remaining scan deadline budget."}
	}

	pCtx, cancel := context.WithTimeout(ctx, 1600*time.Millisecond)
	defer cancel()

	var rawConn net.Conn
	var err error
	if isStartTLSProtocol(protoKind) {
		rawConn, _, err = upgradePinnedStartTLS(pCtx, pinnedIP, port, protoKind)
		if err != nil {
			return LegacyProtocolAttempt{Status: "inconclusive", ReasonCode: "starttls_upgrade_failed", Detail: err.Error()}
		}
	} else {
		d := &net.Dialer{Timeout: 1200 * time.Millisecond}
		rawConn, err = d.DialContext(pCtx, "tcp", net.JoinHostPort(pinnedIP.String(), strconv.Itoa(port)))
		if err != nil {
			return LegacyProtocolAttempt{Status: "inconclusive", ReasonCode: "dial_failed", Detail: err.Error()}
		}
	}
	defer rawConn.Close()
	if dl, ok := pCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	}

	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         host,
		MinVersion:         ver,
		MaxVersion:         ver,
		CipherSuites:       ciphers,
		InsecureSkipVerify: true, // Testing protocol version acceptance only
	})

	err = tlsConn.HandshakeContext(pCtx)
	if err == nil {
		st := tlsConn.ConnectionState()
		_ = tlsConn.Close()
		return LegacyProtocolAttempt{
			Status:     "accepted",
			Cipher:     tls.CipherSuiteName(st.CipherSuite),
			ReasonCode: "handshake_completed",
			Detail:     fmt.Sprintf("Server completed deprecated %s handshake with %s.", tlsVersionName(st.Version), tls.CipherSuiteName(st.CipherSuite)),
		}
	}

	// Strictly inspect peer-sent TLS alerts: Go TCP crypto/tls wraps remote alerts in
	// *net.OpError{Op: "remote error", Err: alert(code)} whose Err.Error() matches tls.AlertError(code).Error(),
	// while QUICConn wraps tls.AlertError directly (Codex P1-5).
	var alertErr tls.AlertError
	if errors.As(err, &alertErr) {
		return classifyPeerTLSAlert(uint8(alertErr), alertErr.Error())
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr != nil && opErr.Op == "remote error" && opErr.Err != nil {
		msg := opErr.Err.Error()
		switch msg {
		case tls.AlertError(70).Error():
			return classifyPeerTLSAlert(70, msg)
		case tls.AlertError(40).Error():
			return classifyPeerTLSAlert(40, msg)
		default:
			return LegacyProtocolAttempt{
				Status:     "inconclusive",
				ReasonCode: "peer_tls_alert",
				Detail:     fmt.Sprintf("Peer returned remote TLS alert (%s).", msg),
			}
		}
	}

	if errors.Is(err, context.DeadlineExceeded) {
		return LegacyProtocolAttempt{Status: "inconclusive", ReasonCode: "timeout", Detail: "Legacy handshake attempt timed out."}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) {
		return LegacyProtocolAttempt{Status: "inconclusive", ReasonCode: "transport_closed", Detail: fmt.Sprintf("Connection closed without explicit TLS alert (%v).", err)}
	}
	return LegacyProtocolAttempt{Status: "inconclusive", ReasonCode: "handshake_error", Detail: err.Error()}
}

func classifyPeerTLSAlert(code uint8, msg string) LegacyProtocolAttempt {
	switch code {
	case 70: // protocol_version
		return LegacyProtocolAttempt{
			Status:     "rejected",
			ReasonCode: "peer_protocol_version_alert",
			Detail:     "Peer returned TLS alert protocol_version (70).",
		}
	case 40: // handshake_failure (could be cipher mismatch or version policy)
		return LegacyProtocolAttempt{
			Status:     "inconclusive",
			ReasonCode: "peer_handshake_failure_alert",
			Detail:     "Peer returned generic TLS handshake_failure alert (40); may reflect cipher mismatch or version policy.",
		}
	default:
		return LegacyProtocolAttempt{
			Status:     "inconclusive",
			ReasonCode: fmt.Sprintf("peer_tls_alert_%d", code),
			Detail:     fmt.Sprintf("Peer returned TLS alert %d (%s).", code, msg),
		}
	}
}

func joinStrings(list []string, sep string) string {
	out := ""
	for i, s := range list {
		if i > 0 {
			out += sep
		}
		out += s
	}
	return out
}
