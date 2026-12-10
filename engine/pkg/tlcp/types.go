package tlcp

import (
	"net/netip"
	"strings"
)

// CertSummary captures sanitized, bounded X.509 metadata for a GM/T signing, encryption, or TLS 1.3 leaf certificate.
type CertSummary struct {
	Role          string   `json:"role"` // "sign" | "enc" | "leaf"
	Subject       string   `json:"subject,omitempty"`
	Issuer        string   `json:"issuer,omitempty"`
	PublicKeyAlg  string   `json:"publicKeyAlg,omitempty"`
	KeyUsage      []string `json:"keyUsage,omitempty"`
	KeyUsageValid bool     `json:"keyUsageValid"`
	Verified      bool     `json:"verified"`
	VerifyError   string   `json:"verifyError,omitempty"`
	NotBefore     string   `json:"notBefore,omitempty"`
	NotAfter      string   `json:"notAfter,omitempty"`
}

// TLCPObservation records real GB/T 38636 (TLCP 1.1), IETF RFC 8998 (TLS 1.3 ShangMi),
// or Tongsuo 8.5.0 hybrid SM2+ML-KEM handshake / wire probe results.
type TLCPObservation struct {
	Schema           string       `json:"schema"`
	Mode             string       `json:"mode,omitempty"` // "tlcp" | "rfc8998" | "sm2-pqc"
	Target           string       `json:"target"`
	Host             string       `json:"host"`
	Port             int          `json:"port"`
	AdapterMode      string       `json:"adapterMode"` // "wire-probe-pure-go" | "cgo-tongsuo-ntls"
	TongsuoVersion   string       `json:"tongsuoVersion,omitempty"`
	Status           string       `json:"status"` // "tlcp_full_handshake_verified" | "tlcp_handshake_unverified_cert" | "tlcp_server_hello_observed" | "rfc8998_handshake_verified" | "rfc8998_handshake_unverified_cert" | "sm2_pqc_handshake_verified" | "sm2_pqc_handshake_unverified_cert" | "not_tlcp" | "not_rfc8998" | "not_sm2_pqc" | "adapter_required" | "probe_failed"
	ProtocolVersion  string       `json:"protocolVersion,omitempty"`
	CipherSuite      string       `json:"cipherSuite,omitempty"`
	CipherSuiteHex   string       `json:"cipherSuiteHex,omitempty"`
	NegotiatedGroup  string       `json:"negotiatedGroup,omitempty"`
	IsHybridPQC      bool         `json:"isHybridPqc,omitempty"`
	PeerSignatureAlg string       `json:"peerSignatureAlg,omitempty"`
	DualCertCount    int          `json:"dualCertCount,omitempty"`
	SignCert         *CertSummary `json:"signCert,omitempty"`
	EncCert          *CertSummary `json:"encCert,omitempty"`
	LeafCert         *CertSummary `json:"leafCert,omitempty"`
	CertVerified     bool         `json:"certVerified"`
	CertVerifyError  string       `json:"certVerifyError,omitempty"`
	CAFileUsed       bool         `json:"caFileUsed,omitempty"`
	StrictVerify     bool         `json:"strictVerify,omitempty"`
	HandshakeMs      int64        `json:"handshakeMs"`
	Error            string       `json:"error,omitempty"`
	Summary          string       `json:"summary"`
}

// ProbeOptions controls a single GM/T or hybrid SM2+PQC handshake attempt.
type ProbeOptions struct {
	DialHost     string
	PinnedIP     netip.Addr // If valid, dial this exact validated numeric IP directly (no re-resolution)
	ServerName   string     // Optional explicit SNI (IP literals are never sent in TLS SNI)
	VerifyName   string     // Optional certificate verification identity (DNS or IP); defaults to ServerName then DialHost
	Port         int
	Mode         string // "tlcp" | "rfc8998" | "sm2-pqc" (empty defaults to "tlcp")
	CAFile       string // Optional path to PEM CA bundle; loaded via memory BIO without leaking path in errors
	CAPEM        []byte // Optional pre-loaded PEM CA bundle bytes (overrides CAFile if non-empty)
	StrictVerify bool   // Enforce SSL_VERIFY_PEER + strict NTLS keyUsage during handshake
	CipherSuites string // Optional TLS 1.3 ciphersuites override (for empirical matrix verification)
}

// GMProbeBundle aggregates all three GM/T & hybrid PQC probe tracks against a single endpoint.
type GMProbeBundle struct {
	Schema         string           `json:"schema"`
	Target         string           `json:"target"`
	Host           string           `json:"host"`
	Port           int              `json:"port"`
	AdapterMode    string           `json:"adapterMode"`
	TongsuoVersion string           `json:"tongsuoVersion,omitempty"`
	CAFileUsed     bool             `json:"caFileUsed,omitempty"`
	StrictVerify   bool             `json:"strictVerify,omitempty"`
	TLCP           *TLCPObservation `json:"tlcp,omitempty"`
	RFC8998        *TLCPObservation `json:"rfc8998,omitempty"`
	SM2PQC         *TLCPObservation `json:"sm2Pqc,omitempty"`
}

const (
	// TLCPVersion11 is the GB/T 38636-2020 / GM/T 0024-2014 TLCP 1.1 wire protocol version (0x0101).
	TLCPVersion11 uint16 = 0x0101

	ModeTLCP    = "tlcp"
	ModeRFC8998 = "rfc8998"
	ModeSM2PQC  = "sm2-pqc"
	ModeAll     = "all"
)

// Standard GB/T 38636 TLCP 1.1 cipher suite IDs.
var tlcpCipherNames = map[uint16]string{
	0xe011: "ECDHE_SM4_CBC_SM3",
	0xe013: "ECC_SM4_CBC_SM3",
	0xe015: "IBSDH_SM4_CBC_SM3",
	0xe017: "IBC_SM4_CBC_SM3",
	0xe019: "RSA_SM4_CBC_SM3",
	0xe01a: "RSA_SM4_CBC_SHA256",
	0xe051: "ECC_SM4_GCM_SM3",
	0xe053: "ECDHE_SM4_GCM_SM3",
	0xe055: "IBSDH_SM4_GCM_SM3",
	0xe057: "IBC_SM4_GCM_SM3",
	0xe059: "RSA_SM4_GCM_SM3",
	0xe05a: "RSA_SM4_GCM_SHA256",
}

func cipherName(id uint16) string {
	if name, ok := tlcpCipherNames[id]; ok {
		return name
	}
	return "UNKNOWN_TLCP_CIPHER"
}

// NormalizeMode validates and canonicalizes a probe mode string.
func NormalizeMode(mode string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", ModeTLCP:
		return ModeTLCP, true
	case ModeRFC8998:
		return ModeRFC8998, true
	case ModeSM2PQC:
		return ModeSM2PQC, true
	default:
		return "", false
	}
}

// SanitizePeerText strips ASCII control characters, ANSI escape sequences, and newlines from
// untrusted peer-supplied strings (such as X.509 Subject/Issuer) and bounds byte length.
func SanitizePeerText(raw string, maxLen int) string {
	if maxLen <= 0 {
		maxLen = 256
	}
	var b strings.Builder
	b.Grow(min(len(raw), maxLen))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		// Strip ANSI CSI sequences (ESC [ ... final byte)
		if c == 0x1b && i+1 < len(raw) && raw[i+1] == '[' {
			i += 2
			for i < len(raw) && !(raw[i] >= 0x40 && raw[i] <= 0x7e) {
				i++
			}
			continue
		}
		if c < 0x20 || c == 0x7f {
			if c == '\t' || c == '\n' || c == '\r' {
				b.WriteByte(' ')
			}
			continue
		}
		if b.Len() >= maxLen {
			break
		}
		b.WriteByte(c)
	}
	return strings.TrimSpace(b.String())
}

// ResolveSNIAndVerify splits TLS SNI (never an IP literal per RFC 6066) from the
// certificate verification identity (supporting both DNS and IP SANs).
// When explicit ServerName is omitted and DialHost is a DNS name, DialHost is sent as SNI (Codex P2-7).
func ResolveSNIAndVerify(opts ProbeOptions) (sni string, verifyName string, verifyIsIP bool) {
	rawSNI := strings.TrimSpace(opts.ServerName)
	if rawSNI != "" {
		if _, err := netip.ParseAddr(rawSNI); err != nil {
			sni = rawSNI
		}
	} else if dh := strings.TrimSpace(opts.DialHost); dh != "" {
		if _, err := netip.ParseAddr(dh); err != nil {
			sni = dh
		}
	}
	verifyName = strings.TrimSpace(opts.VerifyName)
	if verifyName == "" {
		if rawSNI != "" {
			verifyName = rawSNI
		} else if opts.DialHost != "" {
			verifyName = strings.TrimSpace(opts.DialHost)
		} else if opts.PinnedIP.IsValid() {
			verifyName = opts.PinnedIP.String()
		}
	}
	if addr, err := netip.ParseAddr(verifyName); err == nil {
		verifyName = addr.Unmap().String()
		verifyIsIP = true
	}
	return sni, verifyName, verifyIsIP
}
