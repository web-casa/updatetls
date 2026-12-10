package wire

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	starttlsMaxLineBytes      = 4096
	starttlsMaxLinesPerPhase  = 64
	starttlsMaxPlaintextBytes = 64 * 1024
)

// StartTLSObservation captures a zero-credential SMTP (RFC 3207) or IMAP (RFC 3501) STARTTLS handshake observation.
type StartTLSObservation struct {
	Protocol                 string   `json:"protocol"` // "smtp" | "imap"
	Addr                     string   `json:"addr"`
	SNI                      string   `json:"sni,omitempty"`
	ModeObserved             string   `json:"modeObserved"` // "starttls" | "declined" | "preauth_unavailable" | "server_closed" | "unexpected_pipelined_bytes" | "error"
	UnauthenticatedBanner    string   `json:"unauthenticatedBanner,omitempty"`
	TLSVersion               string   `json:"tlsVersion,omitempty"`
	CipherSuite              string   `json:"cipherSuite,omitempty"`
	NegotiatedGroup          string   `json:"negotiatedGroup,omitempty"`
	IsHybridMLKEM            bool     `json:"isHybridMlKem"`
	CertVerifyStatus         string   `json:"certVerifyStatus"`
	CertVerifyError          string   `json:"certVerifyError,omitempty"`
	LeafSubject              string   `json:"leafSubject,omitempty"`
	DurationMs               int64    `json:"durationMs"`
	ServerError              string   `json:"serverError,omitempty"`
	PeerCertDERs             [][]byte `json:"-"`
	TLSSCTs                  [][]byte `json:"-"`
}

type boundedLineReader struct {
	br             *bufio.Reader
	remainingBytes int
}

func newBoundedLineReader(r io.Reader) *boundedLineReader {
	return &boundedLineReader{
		br:             bufio.NewReaderSize(r, starttlsMaxLineBytes),
		remainingBytes: starttlsMaxPlaintextBytes,
	}
}

func (b *boundedLineReader) readLine() (string, error) {
	if b.remainingBytes <= 0 {
		return "", fmt.Errorf("plaintext protocol exceeded %d-byte safety cap", starttlsMaxPlaintextBytes)
	}
	var line []byte
	for {
		frag, isPrefix, err := b.br.ReadLine()
		if err != nil {
			return "", err
		}
		b.remainingBytes -= len(frag) + 2
		if len(line)+len(frag) > starttlsMaxLineBytes {
			return "", fmt.Errorf("protocol line exceeded %d-byte cap", starttlsMaxLineBytes)
		}
		line = append(line, frag...)
		if !isPrefix {
			return string(line), nil
		}
		if b.remainingBytes <= 0 {
			return "", fmt.Errorf("plaintext protocol exceeded %d-byte safety cap", starttlsMaxPlaintextBytes)
		}
	}
}

// readSMTPReply reads a single or multi-line SMTP response enforcing consistent 3-digit reply codes.
func readSMTPReply(lr *boundedLineReader) (code string, lines []string, err error) {
	for i := 0; i < starttlsMaxLinesPerPhase; i++ {
		line, rErr := lr.readLine()
		if rErr != nil {
			return "", nil, rErr
		}
		if len(line) < 3 || !isThreeDigits(line[:3]) {
			return "", nil, fmt.Errorf("malformed SMTP reply line")
		}
		if code == "" {
			code = line[:3]
		} else if line[:3] != code {
			return "", nil, fmt.Errorf("inconsistent SMTP multiline reply code (%s vs %s)", code, line[:3])
		}
		lines = append(lines, line)
		if len(line) == 3 || line[3] == ' ' {
			return code, lines, nil
		}
		if line[3] != '-' {
			return "", nil, fmt.Errorf("invalid SMTP continuation separator")
		}
	}
	return "", nil, fmt.Errorf("SMTP reply exceeded %d-line safety cap", starttlsMaxLinesPerPhase)
}

func isThreeDigits(s string) bool {
	if len(s) != 3 {
		return false
	}
	for i := 0; i < 3; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func truncateBanner(s string) string {
	b := []byte(s)
	if len(b) > 128 {
		b = b[:128]
	}
	return strings.TrimSpace(sanitizePrintable(b))
}

// ProbeSMTPStartTLS executes a bounded RFC 3207 SMTP STARTTLS probe.
// Pre-TLS EHLO capabilities are discarded upon upgrade and never treated as authenticated.
// Rejects any extra bytes already present in the local read buffer after the 220 STARTTLS reply
// before passing the socket to TLS (does NOT claim a complete MITM/downgrade defense — Codex P1-5).
func ProbeSMTPStartTLS(ctx context.Context, spec TargetSpec) (*StartTLSObservation, error) {
	start := time.Now()
	rawConn, err := dialPinnedTarget(ctx, spec)
	if err != nil {
		return nil, fmt.Errorf("smtp dial failed: %w", err)
	}
	defer rawConn.Close()

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(6 * time.Second)
	}
	_ = rawConn.SetDeadline(deadline)

	obs := &StartTLSObservation{
		Protocol:         "smtp",
		Addr:             spec.Addr,
		SNI:              spec.SNI,
		ModeObserved:     "error",
		CertVerifyStatus: "not_attempted",
	}

	lr := newBoundedLineReader(rawConn)

	// 1. Server greeting (expect 220)
	code, lines, err := readSMTPReply(lr)
	if err != nil {
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("failed reading SMTP greeting: %w", err)
	}
	if len(lines) > 0 {
		obs.UnauthenticatedBanner = truncateBanner(lines[0])
	}
	if code != "220" {
		obs.ServerError = fmt.Sprintf("SMTP greeting returned %s", code)
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("%s", obs.ServerError)
	}

	// 2. EHLO
	if _, err := rawConn.Write([]byte("EHLO updatetls.probe\r\n")); err != nil {
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("failed sending EHLO: %w", err)
	}
	code, ehloLines, err := readSMTPReply(lr)
	if err != nil {
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("failed reading EHLO reply: %w", err)
	}
	if code != "250" {
		obs.ServerError = fmt.Sprintf("EHLO rejected with %s", code)
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("%s", obs.ServerError)
	}

	starttlsAdvertised := false
	for _, l := range ehloLines[1:] { // skip greeting line (250-<domain>)
		if len(l) > 4 {
			fields := strings.Fields(strings.ToUpper(strings.TrimSpace(l[4:])))
			if len(fields) > 0 && fields[0] == "STARTTLS" {
				starttlsAdvertised = true
				break
			}
		}
	}
	if !starttlsAdvertised {
		_, _ = rawConn.Write([]byte("QUIT\r\n"))
		obs.ModeObserved = "declined"
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, nil
	}

	// 3. STARTTLS
	if _, err := rawConn.Write([]byte("STARTTLS\r\n")); err != nil {
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("failed sending STARTTLS: %w", err)
	}
	code, _, err = readSMTPReply(lr)
	if err != nil {
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("failed reading STARTTLS reply: %w", err)
	}
	if code != "220" {
		obs.ModeObserved = "declined"
		obs.ServerError = fmt.Sprintf("STARTTLS rejected with %s", code)
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, nil
	}

	// Reject any extra plaintext bytes already buffered after 220 Ready to start TLS
	if lr.br.Buffered() > 0 {
		obs.ModeObserved = "unexpected_pipelined_bytes"
		obs.ServerError = fmt.Sprintf("server sent %d unexpected buffered plaintext byte(s) after 220 STARTTLS reply", lr.br.Buffered())
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("%s", obs.ServerError)
	}

	// 4. Upgrade in-place to Go 1.27 hybrid ML-KEM TLS (no HTTP ALPN)
	cfg, verifyName := buildTargetTLSConfig(spec, nil)
	tlsConn := tls.Client(rawConn, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("SMTP STARTTLS handshake failed: %w", err)
	}
	defer tlsConn.Close()

	cs := tlsConn.ConnectionState()
	obs.ModeObserved = "starttls"
	obs.TLSVersion = TLSVersionString(cs.Version)
	obs.CipherSuite = tls.CipherSuiteName(cs.CipherSuite)
	obs.NegotiatedGroup, obs.IsHybridMLKEM = CurveName(cs.CurveID)
	obs.CertVerifyStatus, obs.CertVerifyError, obs.LeafSubject = verifyPeerChain(cs.PeerCertificates, verifyName)
	obs.PeerCertDERs = extractPeerDERs(cs.PeerCertificates)
	obs.TLSSCTs = cs.SignedCertificateTimestamps
	obs.DurationMs = time.Since(start).Milliseconds()
	// Best-effort clean encrypted QUIT without relying on pre-TLS capabilities
	_, _ = tlsConn.Write([]byte("QUIT\r\n"))
	return obs, nil
}

// ProbeIMAPStartTLS executes a bounded RFC 3501 IMAP STARTTLS probe.
// Correctly distinguishes * PREAUTH (preauth_unavailable) and * BYE (server_closed) from declined STARTTLS.
func ProbeIMAPStartTLS(ctx context.Context, spec TargetSpec) (*StartTLSObservation, error) {
	start := time.Now()
	rawConn, err := dialPinnedTarget(ctx, spec)
	if err != nil {
		return nil, fmt.Errorf("imap dial failed: %w", err)
	}
	defer rawConn.Close()

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(6 * time.Second)
	}
	_ = rawConn.SetDeadline(deadline)

	obs := &StartTLSObservation{
		Protocol:         "imap",
		Addr:             spec.Addr,
		SNI:              spec.SNI,
		ModeObserved:     "error",
		CertVerifyStatus: "not_attempted",
	}

	lr := newBoundedLineReader(rawConn)

	// 1. Read untagged IMAP greeting (* OK / * PREAUTH / * BYE)
	greet, err := lr.readLine()
	if err != nil {
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("failed reading IMAP greeting: %w", err)
	}
	obs.UnauthenticatedBanner = truncateBanner(greet)
	upGreet := strings.ToUpper(strings.TrimSpace(greet))
	switch {
	case strings.HasPrefix(upGreet, "* PREAUTH"):
		obs.ModeObserved = "preauth_unavailable"
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, nil
	case strings.HasPrefix(upGreet, "* BYE"):
		obs.ModeObserved = "server_closed"
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, nil
	case !strings.HasPrefix(upGreet, "* OK"):
		obs.ServerError = "unexpected IMAP greeting"
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("unexpected IMAP greeting")
	}

	// 2. Request CAPABILITY explicitly
	if _, err := rawConn.Write([]byte("A001 CAPABILITY\r\n")); err != nil {
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("failed sending IMAP CAPABILITY: %w", err)
	}
	starttlsAdvertised := false
	capDone := false
	for i := 0; i < starttlsMaxLinesPerPhase; i++ {
		line, rErr := lr.readLine()
		if rErr != nil {
			obs.DurationMs = time.Since(start).Milliseconds()
			return obs, fmt.Errorf("failed reading IMAP CAPABILITY response: %w", rErr)
		}
		up := strings.ToUpper(strings.TrimSpace(line))
		if strings.HasPrefix(up, "* CAPABILITY ") {
			for _, tok := range strings.Fields(up[len("* CAPABILITY "):]) {
				if tok == "STARTTLS" {
					starttlsAdvertised = true
				}
			}
		} else if strings.HasPrefix(up, "A001 OK") {
			capDone = true
			break
		} else if strings.HasPrefix(up, "A001 NO") || strings.HasPrefix(up, "A001 BAD") {
			obs.ServerError = "IMAP CAPABILITY rejected"
			obs.DurationMs = time.Since(start).Milliseconds()
			return obs, fmt.Errorf("IMAP CAPABILITY rejected")
		} else if strings.HasPrefix(up, "* BYE") {
			obs.ModeObserved = "server_closed"
			obs.DurationMs = time.Since(start).Milliseconds()
			return obs, nil
		}
	}
	if !capDone {
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("IMAP CAPABILITY exceeded line cap without A001 OK")
	}
	if !starttlsAdvertised {
		_, _ = rawConn.Write([]byte("A002 LOGOUT\r\n"))
		obs.ModeObserved = "declined"
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, nil
	}

	// 3. Send A002 STARTTLS
	if _, err := rawConn.Write([]byte("A002 STARTTLS\r\n")); err != nil {
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("failed sending IMAP STARTTLS: %w", err)
	}
	stDone := false
	for i := 0; i < starttlsMaxLinesPerPhase; i++ {
		line, rErr := lr.readLine()
		if rErr != nil {
			obs.DurationMs = time.Since(start).Milliseconds()
			return obs, fmt.Errorf("failed reading IMAP STARTTLS response: %w", rErr)
		}
		up := strings.ToUpper(strings.TrimSpace(line))
		if strings.HasPrefix(up, "A002 OK") {
			stDone = true
			break
		}
		if strings.HasPrefix(up, "A002 NO") || strings.HasPrefix(up, "A002 BAD") {
			obs.ModeObserved = "declined"
			obs.ServerError = "IMAP STARTTLS rejected"
			obs.DurationMs = time.Since(start).Milliseconds()
			return obs, nil
		}
		if strings.HasPrefix(up, "* BYE") {
			obs.ModeObserved = "server_closed"
			obs.DurationMs = time.Since(start).Milliseconds()
			return obs, nil
		}
	}
	if !stDone {
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("IMAP STARTTLS exceeded line cap without A002 OK")
	}

	if lr.br.Buffered() > 0 {
		obs.ModeObserved = "unexpected_pipelined_bytes"
		obs.ServerError = fmt.Sprintf("server sent %d unexpected buffered plaintext byte(s) after A002 OK STARTTLS", lr.br.Buffered())
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("%s", obs.ServerError)
	}

	// 4. Upgrade in-place to Go 1.27 hybrid ML-KEM TLS
	cfg, verifyName := buildTargetTLSConfig(spec, nil)
	tlsConn := tls.Client(rawConn, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		obs.DurationMs = time.Since(start).Milliseconds()
		return obs, fmt.Errorf("IMAP STARTTLS handshake failed: %w", err)
	}
	defer tlsConn.Close()

	cs := tlsConn.ConnectionState()
	obs.ModeObserved = "starttls"
	obs.TLSVersion = TLSVersionString(cs.Version)
	obs.CipherSuite = tls.CipherSuiteName(cs.CipherSuite)
	obs.NegotiatedGroup, obs.IsHybridMLKEM = CurveName(cs.CurveID)
	obs.CertVerifyStatus, obs.CertVerifyError, obs.LeafSubject = verifyPeerChain(cs.PeerCertificates, verifyName)
	obs.PeerCertDERs = extractPeerDERs(cs.PeerCertificates)
	obs.TLSSCTs = cs.SignedCertificateTimestamps
	obs.DurationMs = time.Since(start).Milliseconds()
	_, _ = tlsConn.Write([]byte("A003 LOGOUT\r\n"))
	return obs, nil
}
