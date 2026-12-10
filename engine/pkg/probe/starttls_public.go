package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	publicStartTLSMaxLineBytes = 4096
	publicStartTLSMaxLines     = 64
	publicStartTLSBudget       = 3000 * time.Millisecond
)

// StartTLSObservation records bounded, fail-closed SMTP (587) or IMAP (143) plaintext STARTTLS upgrade metadata.
type StartTLSObservation struct {
	Protocol                      string `json:"protocol"` // "smtp-starttls" | "imap-starttls"
	Banner                        string `json:"banner,omitempty"`
	StartTLSAdvertised            bool   `json:"starttlsAdvertised"`
	Upgraded                      bool   `json:"upgraded"`
	UnexpectedPreTLSBytesObserved bool   `json:"unexpectedPreTlsBytesObserved"`
	Caveat                        string `json:"caveat"`
	Error                         string `json:"error,omitempty"`
}

func isStartTLSProtocol(protoKind string) bool {
	return protoKind == "smtp-starttls" || protoKind == "imap-starttls"
}

func readPublicStartTLSLine(br *bufio.Reader) (string, error) {
	var out []byte
	for {
		frag, isPrefix, err := br.ReadLine()
		if err != nil {
			return "", err
		}
		if len(out)+len(frag) > publicStartTLSMaxLineBytes {
			return "", errors.New("STARTTLS server response line exceeded 4096-byte safety cap")
		}
		out = append(out, frag...)
		if !isPrefix {
			return string(out), nil
		}
	}
}

func readPublicSMTPReply(br *bufio.Reader) (string, []string, error) {
	var lines []string
	var expectedCode string
	for i := 0; i < publicStartTLSMaxLines; i++ {
		line, err := readPublicStartTLSLine(br)
		if err != nil {
			return "", lines, err
		}
		if len(line) < 3 || line[0] < '0' || line[0] > '9' || line[1] < '0' || line[1] > '9' || line[2] < '0' || line[2] > '9' {
			return "", lines, errors.New("malformed SMTP response code")
		}
		code := line[:3]
		if expectedCode == "" {
			expectedCode = code
		} else if code != expectedCode {
			return "", lines, fmt.Errorf("inconsistent SMTP multiline status code (%s vs %s)", expectedCode, code)
		}
		lines = append(lines, line)
		if len(line) == 3 || line[3] == ' ' {
			return code, lines, nil
		}
		if line[3] != '-' {
			return "", lines, errors.New("malformed SMTP continuation separator")
		}
	}
	return "", lines, errors.New("SMTP response exceeded 64-line safety cap")
}

func sanitizePublicBanner(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if r >= 0x20 && r <= 0x7e {
			b.WriteRune(r)
		}
		if b.Len() >= 180 {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

// upgradePinnedStartTLS connects to the already SSRF-validated pinnedIP, negotiates SMTP/IMAP STARTTLS
// strictly up to the TLS upgrade boundary (zero credentials, zero mail delivery), discards pre-TLS
// capabilities per RFC 2595/3501, and aborts if unexpected pre-TLS plaintext bytes remain buffered (Codex P1-3).
func upgradePinnedStartTLS(ctx context.Context, pinnedIP netip.Addr, port int, protoKind string) (net.Conn, *StartTLSObservation, error) {
	obs := &StartTLSObservation{
		Protocol: protoKind,
		Caveat:   "Checks whether extra plaintext bytes were already buffered in the client reader immediately after the STARTTLS ready reply (aborts on unexpected bytes). A false value is non-exhaustive and does NOT constitute a server-side CVE-2011-0411 command-injection test.",
	}

	deadline := time.Now().Add(publicStartTLSBudget)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(deadline) {
		deadline = ctxDL
	}
	dialCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	dialer := &net.Dialer{Timeout: 2500 * time.Millisecond}
	rawConn, err := dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(pinnedIP.String(), strconv.Itoa(port)))
	if err != nil {
		obs.Error = err.Error()
		return nil, obs, err
	}
	_ = rawConn.SetDeadline(deadline)
	br := bufio.NewReaderSize(rawConn, 4096)

	fail := func(err error) (net.Conn, *StartTLSObservation, error) {
		obs.Error = err.Error()
		_ = rawConn.Close()
		return nil, obs, err
	}

	switch protoKind {
	case "smtp-starttls":
		code, lines, err := readPublicSMTPReply(br)
		if err != nil {
			return fail(fmt.Errorf("SMTP greeting failed: %w", err))
		}
		if len(lines) > 0 {
			obs.Banner = sanitizePublicBanner(lines[0])
		}
		if code != "220" {
			return fail(fmt.Errorf("SMTP server rejected greeting with %s", code))
		}

		if _, err := io.WriteString(rawConn, "EHLO updatetls.probe\r\n"); err != nil {
			return fail(fmt.Errorf("SMTP EHLO write failed: %w", err))
		}
		ehloCode, ehloLines, err := readPublicSMTPReply(br)
		if err != nil {
			return fail(fmt.Errorf("SMTP EHLO reply failed: %w", err))
		}
		if ehloCode != "250" {
			return fail(fmt.Errorf("SMTP EHLO returned %s", ehloCode))
		}
		for _, ln := range ehloLines {
			rest := strings.TrimSpace(ln[min(4, len(ln)):])
			if strings.EqualFold(rest, "STARTTLS") || strings.HasPrefix(strings.ToUpper(rest), "STARTTLS ") {
				obs.StartTLSAdvertised = true
				break
			}
		}
		if !obs.StartTLSAdvertised {
			return fail(errors.New("SMTP server did not advertise STARTTLS in EHLO capabilities"))
		}

		if _, err := io.WriteString(rawConn, "STARTTLS\r\n"); err != nil {
			return fail(fmt.Errorf("SMTP STARTTLS write failed: %w", err))
		}
		stCode, _, err := readPublicSMTPReply(br)
		if err != nil {
			return fail(fmt.Errorf("SMTP STARTTLS reply failed: %w", err))
		}
		if stCode != "220" {
			return fail(fmt.Errorf("SMTP STARTTLS rejected with %s", stCode))
		}
		if br.Buffered() > 0 {
			obs.UnexpectedPreTLSBytesObserved = true
			return fail(fmt.Errorf("unexpected %d plaintext byte(s) buffered immediately after SMTP 220 Ready for TLS", br.Buffered()))
		}
		obs.Upgraded = true
		return rawConn, obs, nil

	case "imap-starttls":
		greeting, err := readPublicStartTLSLine(br)
		if err != nil {
			return fail(fmt.Errorf("IMAP greeting failed: %w", err))
		}
		obs.Banner = sanitizePublicBanner(greeting)
		if !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(greeting)), "* OK") {
			return fail(errors.New("IMAP server did not send '* OK' greeting"))
		}

		if _, err := io.WriteString(rawConn, "a001 CAPABILITY\r\n"); err != nil {
			return fail(fmt.Errorf("IMAP CAPABILITY write failed: %w", err))
		}
		capOK := false
		for i := 0; i < publicStartTLSMaxLines; i++ {
			ln, rErr := readPublicStartTLSLine(br)
			if rErr != nil {
				return fail(fmt.Errorf("IMAP CAPABILITY reply failed: %w", rErr))
			}
			up := strings.ToUpper(strings.TrimSpace(ln))
			if strings.HasPrefix(up, "* CAPABILITY ") {
				for _, tok := range strings.Fields(up[len("* CAPABILITY "):]) {
					if tok == "STARTTLS" {
						obs.StartTLSAdvertised = true
					}
				}
			} else if strings.HasPrefix(up, "A001 ") {
				if strings.HasPrefix(up, "A001 OK") {
					capOK = true
					break
				}
				return fail(fmt.Errorf("IMAP CAPABILITY rejected: %s", sanitizePublicBanner(ln)))
			}
		}
		if !capOK {
			return fail(errors.New("IMAP CAPABILITY did not complete within 64 lines"))
		}
		if !obs.StartTLSAdvertised {
			return fail(errors.New("IMAP server did not advertise STARTTLS capability"))
		}

		if _, err := io.WriteString(rawConn, "a002 STARTTLS\r\n"); err != nil {
			return fail(fmt.Errorf("IMAP STARTTLS write failed: %w", err))
		}
		stOK := false
		for i := 0; i < publicStartTLSMaxLines; i++ {
			ln, rErr := readPublicStartTLSLine(br)
			if rErr != nil {
				return fail(fmt.Errorf("IMAP STARTTLS reply failed: %w", rErr))
			}
			up := strings.ToUpper(strings.TrimSpace(ln))
			if strings.HasPrefix(up, "* ") {
				continue // Untagged informational response before tagged completion (RFC 3501)
			}
			if strings.HasPrefix(up, "A002 ") {
				if strings.HasPrefix(up, "A002 OK") {
					stOK = true
					break
				}
				return fail(fmt.Errorf("IMAP STARTTLS rejected: %s", sanitizePublicBanner(ln)))
			}
			return fail(errors.New("malformed IMAP response before A002 completion"))
		}
		if !stOK {
			return fail(errors.New("IMAP STARTTLS did not complete within 64 lines"))
		}
		if br.Buffered() > 0 {
			obs.UnexpectedPreTLSBytesObserved = true
			return fail(fmt.Errorf("unexpected %d plaintext byte(s) buffered immediately after IMAP A002 OK", br.Buffered()))
		}
		// Pre-TLS capabilities are intentionally discarded after TLS upgrade per RFC 2595/3501.
		obs.Upgraded = true
		return rawConn, obs, nil

	default:
		return fail(fmt.Errorf("unsupported STARTTLS protocol %q", protoKind))
	}
}

// dialPinnedProtocolTLS connects to pinnedIP:port (upgrading via STARTTLS when required),
// executes a TLS handshake with wire-level ClientHello/HRR tap metrics, verifies certificates
// against the system root store, and cleanly tears down (sending QUIT/LOGOUT on STARTTLS).
func dialPinnedProtocolTLS(ctx context.Context, pinnedIP netip.Addr, host string, port int, protoKind string, curves []tls.CurveID) (tls.ConnectionState, HandshakeTapMetrics, int64, bool, string, *StartTLSObservation, error) {
	if !isStartTLSProtocol(protoKind) {
		st, wire, ms, verified, vErr, err := dialPinnedTLS(ctx, pinnedIP, host, port, protoKind, curves)
		return st, wire, ms, verified, vErr, nil, err
	}

	rawConn, stObs, err := upgradePinnedStartTLS(ctx, pinnedIP, port, protoKind)
	if err != nil {
		return tls.ConnectionState{}, HandshakeTapMetrics{}, 0, false, "", stObs, err
	}
	defer rawConn.Close()

	tap := newTLSTapConn(rawConn)
	tlsConf := &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
		CurvePreferences:   curves,
		InsecureSkipVerify: true, // Verified explicitly below against system pool + Chrome Root Store
	}
	tlsConn := tls.Client(tap, tlsConf)
	hsCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	if dl, ok := hsCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	}

	start := time.Now()
	if err := tlsConn.HandshakeContext(hsCtx); err != nil {
		metrics := tap.StopCapture()
		return tls.ConnectionState{}, metrics, time.Since(start).Milliseconds(), false, "", stObs, err
	}
	elapsed := time.Since(start).Milliseconds()
	state := tlsConn.ConnectionState()
	metrics := tap.StopCapture()

	// Graceful protocol close after handshake (zero credentials, zero mail delivery)
	_ = rawConn.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
	if protoKind == "smtp-starttls" {
		_, _ = io.WriteString(tlsConn, "QUIT\r\n")
	} else if protoKind == "imap-starttls" {
		_, _ = io.WriteString(tlsConn, "a003 LOGOUT\r\n")
	}
	_ = tlsConn.Close()

	verified := false
	verifyErr := ""
	if len(state.PeerCertificates) > 0 {
		inters := x509.NewCertPool()
		for _, c := range state.PeerCertificates[1:] {
			inters.AddCert(c)
		}
		if _, vErr := state.PeerCertificates[0].Verify(x509.VerifyOptions{
			DNSName:       host,
			Intermediates: inters,
			CurrentTime:   time.Now(),
		}); vErr == nil {
			verified = true
		} else {
			verifyErr = vErr.Error()
		}
	}

	return state, metrics, elapsed, verified, verifyErr, stObs, nil
}
