package wire

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

const (
	sshClientBanner        = "SSH-2.0-UpdateTLS_Probe\r\n"
	sshMaxPreBannerLines   = 32
	sshMaxBannerLineBytes  = 255
	sshMaxPreBannerBytes   = 8192
	sshMaxPacketBytes      = 35000 // RFC 4253 Section 6.1 minimum supported packet ceiling
	sshMaxPacketsBeforeKex = 8
	sshMaxCumulativeBytes  = 65536
	sshMaxNameListBytes    = 16384
)

// SSHKexObservation holds unauthenticated server KEXINIT wire advertisement data.
type SSHKexObservation struct {
	Addr              string   `json:"addr"`
	ServerBanner      string   `json:"serverBanner"`
	PreBannerLines    int      `json:"preBannerLines"`
	RawKexAlgorithms  []string `json:"rawKexAlgorithms"`
	KexAlgorithms     []string `json:"kexAlgorithms"`
	PseudoAlgorithms  []string `json:"pseudoAlgorithms"`
	HostKeyAlgorithms []string `json:"hostKeyAlgorithms"`
	HasMLKEM768       bool     `json:"hasMlKem768"`
	HasSNTRUP761      bool     `json:"hasSntrup761"`
	MLKEMPreferred    bool     `json:"mlKemPreferred"`
	DurationMs        int64    `json:"durationMs"`
	DisconnectReason  string   `json:"disconnectReason,omitempty"`
}

func isSSHPseudoKex(alg string) bool {
	switch alg {
	case "ext-info-s", "ext-info-c", "kex-strict-s-v00@openssh.com", "kex-strict-c-v00@openssh.com":
		return true
	default:
		return strings.HasPrefix(alg, "ext-info-") || strings.HasPrefix(alg, "kex-strict-")
	}
}

// ProbeSSHKexInitSpec resolves spec.Host, enforces loopback pinning via dialPinnedTarget,
// exchanges RFC 4253 version banners, parses SSH_MSG_KEXINIT, and disconnects cleanly.
func ProbeSSHKexInitSpec(ctx context.Context, spec TargetSpec) (*SSHKexObservation, error) {
	start := time.Now()
	conn, err := dialPinnedTarget(ctx, spec)
	if err != nil {
		return nil, fmt.Errorf("ssh dial failed: %w", err)
	}
	defer conn.Close()
	return probeSSHKexInitConn(ctx, conn, spec.Addr, start)
}

// ProbeSSHKexInit connects to an SSH server, exchanges version banners per RFC 4253 §4.2,
// parses the server's unauthenticated SSH_MSG_KEXINIT (msg 20) binary packet, and disconnects
// cleanly without attempting authentication.
func ProbeSSHKexInit(ctx context.Context, addr string) (*SSHKexObservation, error) {
	start := time.Now()
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("ssh dial failed: %w", err)
	}
	defer conn.Close()
	return probeSSHKexInitConn(ctx, conn, addr, start)
}

func probeSSHKexInitConn(ctx context.Context, conn net.Conn, addr string, start time.Time) (*SSHKexObservation, error) {

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(5 * time.Second)
	}
	_ = conn.SetDeadline(deadline)

	// Send client identification string first so servers awaiting client banner proceed immediately.
	if _, err := conn.Write([]byte(sshClientBanner)); err != nil {
		return nil, fmt.Errorf("failed writing SSH client banner: %w", err)
	}

	obs := &SSHKexObservation{
		Addr:              addr,
		RawKexAlgorithms:  []string{},
		KexAlgorithms:     []string{},
		PseudoAlgorithms:  []string{},
		HostKeyAlgorithms: []string{},
	}

	br := bufio.NewReaderSize(conn, 4096)

	// 1. Read bounded pre-banner lines until "SSH-" identification line (RFC 4253 §4.2).
	// RFC 4253 §4.2 caps the SSH- identification line at 255 bytes; pre-banner notice lines may be longer (bounded by sshMaxPreBannerBytes).
	totalBannerBytes := 0
	for lineCount := 0; lineCount <= sshMaxPreBannerLines; lineCount++ {
		remaining := sshMaxPreBannerBytes - totalBannerBytes
		if remaining <= 0 {
			return nil, errors.New("SSH server pre-banner output exceeded 8 KiB bound")
		}
		line, err := readBoundedLine(br, remaining)
		if err != nil {
			return nil, fmt.Errorf("failed reading SSH server banner: %w", err)
		}
		totalBannerBytes += len(line)
		trimmed := strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(trimmed, "SSH-") {
			if len(trimmed) > sshMaxBannerLineBytes {
				return nil, errors.New("SSH identification line exceeds RFC 4253 255-byte limit")
			}
			obs.ServerBanner = sanitizeSSHText(trimmed, sshMaxBannerLineBytes)
			obs.PreBannerLines = lineCount
			break
		}
		if lineCount == sshMaxPreBannerLines {
			return nil, errors.New("SSH server sent too many pre-banner lines without identification string")
		}
	}

	// 2. Read bounded binary packets until SSH_MSG_KEXINIT (20).
	cumulativeBytes := 0
	for pktIdx := 0; pktIdx < sshMaxPacketsBeforeKex; pktIdx++ {
		var lenBuf [4]byte
		if _, err := io.ReadFull(br, lenBuf[:]); err != nil {
			return nil, fmt.Errorf("failed reading SSH packet length: %w", err)
		}
		pktLen := binary.BigEndian.Uint32(lenBuf[:])
		if pktLen < 2 || uint64(pktLen)+4 > sshMaxPacketBytes {
			return nil, fmt.Errorf("invalid SSH binary packet length %d", pktLen)
		}
		if (uint64(pktLen)+4)%8 != 0 {
			return nil, fmt.Errorf("unaligned unencrypted SSH packet length %d", pktLen)
		}
		cumulativeBytes += 4 + int(pktLen)
		if cumulativeBytes > sshMaxCumulativeBytes {
			return nil, errors.New("SSH pre-KEX cumulative bytes exceeded bound")
		}

		pktBody := make([]byte, pktLen)
		if _, err := io.ReadFull(br, pktBody); err != nil {
			return nil, fmt.Errorf("failed reading SSH packet body: %w", err)
		}
		padLen := int(pktBody[0])
		if padLen < 4 || 1+padLen >= int(pktLen) {
			return nil, fmt.Errorf("invalid SSH padding length %d in packet of length %d", padLen, pktLen)
		}
		payload := pktBody[1 : int(pktLen)-padLen]
		if len(payload) == 0 {
			return nil, errors.New("empty SSH packet payload")
		}

		msgType := payload[0]
		switch msgType {
		case 1: // SSH_MSG_DISCONNECT
			obs.DisconnectReason = sanitizeSSHText(parseSSHDisconnect(payload[1:]), 256)
			obs.DurationMs = time.Since(start).Milliseconds()
			return obs, fmt.Errorf("server disconnected before KEXINIT: %s", obs.DisconnectReason)
		case 2, 4: // SSH_MSG_IGNORE, SSH_MSG_DEBUG
			continue
		case 20: // SSH_MSG_KEXINIT
			if err := parseKexInitPayload(payload[1:], obs); err != nil {
				return nil, fmt.Errorf("malformed SSH_MSG_KEXINIT: %w", err)
			}
			obs.DurationMs = time.Since(start).Milliseconds()
			return obs, nil
		default:
			return nil, fmt.Errorf("unexpected SSH transport message %d before KEXINIT", msgType)
		}
	}

	return nil, errors.New("did not receive SSH_MSG_KEXINIT within packet limit")
}

func readBoundedLine(br *bufio.Reader, maxLen int) (string, error) {
	var buf []byte
	for {
		b, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		buf = append(buf, b)
		if b == '\n' {
			return string(buf), nil
		}
		if len(buf) >= maxLen {
			return "", errors.New("line exceeds maximum allowed length")
		}
	}
}

func parseSSHDisconnect(data []byte) string {
	if len(data) < 8 {
		return "disconnect (truncated)"
	}
	code := binary.BigEndian.Uint32(data[0:4])
	descLen := binary.BigEndian.Uint32(data[4:8])
	if int(8+descLen) > len(data) || descLen > 256 {
		return fmt.Sprintf("code=%d", code)
	}
	return fmt.Sprintf("code=%d (%s)", code, string(data[8:8+descLen]))
}

func parseKexInitPayload(data []byte, obs *SSHKexObservation) error {
	// RFC 4253 §7.1: 16-byte cookie + 10 name-lists + 1-byte first_kex_packet_follows + 4-byte reserved
	if len(data) < 16 {
		return errors.New("payload shorter than 16-byte cookie")
	}
	pos := 16
	lists := make([][]string, 10)
	for i := 0; i < 10; i++ {
		if pos+4 > len(data) {
			return fmt.Errorf("truncated name-list #%d length", i)
		}
		n := int(binary.BigEndian.Uint32(data[pos : pos+4]))
		pos += 4
		if n < 0 || n > sshMaxNameListBytes || pos+n > len(data) {
			return fmt.Errorf("invalid name-list #%d length %d", i, n)
		}
		rawStr := string(data[pos : pos+n])
		pos += n
		if rawStr != "" {
			parts := strings.Split(rawStr, ",")
			for _, p := range parts {
				p = sanitizeSSHText(strings.TrimSpace(p), 128)
				if p != "" {
					lists[i] = append(lists[i], p)
				}
			}
		}
	}
	if pos+5 > len(data) {
		return errors.New("missing KEXINIT trailing boolean/reserved bytes")
	}

	obs.RawKexAlgorithms = lists[0]
	obs.HostKeyAlgorithms = lists[1]
	for _, alg := range lists[0] {
		if isSSHPseudoKex(alg) {
			obs.PseudoAlgorithms = append(obs.PseudoAlgorithms, alg)
		} else {
			obs.KexAlgorithms = append(obs.KexAlgorithms, alg)
		}
	}

	for idx, alg := range obs.KexAlgorithms {
		if alg == "mlkem768x25519-sha256" {
			obs.HasMLKEM768 = true
			if idx == 0 {
				obs.MLKEMPreferred = true
			}
		}
		if alg == "sntrup761x25519-sha512@openssh.com" || alg == "sntrup761x25519-sha512" {
			obs.HasSNTRUP761 = true
		}
	}
	return nil
}

// sanitizeSSHText strips ANSI/CSI escape sequences and control characters from untrusted SSH peer text.
func sanitizeSSHText(s string, maxLen int) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			i += 2
			for i < len(s) && !(s[i] >= 0x40 && s[i] <= 0x7e) {
				i++
			}
			continue
		}
		if c < 0x20 || c == 0x7f {
			if c == '\t' {
				b.WriteByte(' ')
			}
			continue
		}
		b.WriteByte(c)
		if maxLen > 0 && b.Len() >= maxLen {
			break
		}
	}
	return strings.TrimSpace(b.String())
}
