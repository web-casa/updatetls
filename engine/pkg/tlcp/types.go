package tlcp

// TLCPObservation records real GB/T 38636 (GM/T 0024) TLCP 1.1 handshake or wire probe results.
type TLCPObservation struct {
	Schema          string `json:"schema"`
	Target          string `json:"target"`
	Host            string `json:"host"`
	Port            int    `json:"port"`
	AdapterMode     string `json:"adapterMode"` // "wire-probe-pure-go" | "cgo-tongsuo-ntls"
	Status          string `json:"status"`      // "tlcp_full_handshake_verified" | "tlcp_handshake_unverified_cert" | "tlcp_server_hello_observed" | "not_tlcp" | "probe_failed"
	ProtocolVersion string `json:"protocolVersion,omitempty"`
	CipherSuite     string `json:"cipherSuite,omitempty"`
	CipherSuiteHex  string `json:"cipherSuiteHex,omitempty"`
	DualCertCount   int    `json:"dualCertCount,omitempty"`
	CertVerified    bool   `json:"certVerified"`
	CertVerifyError string `json:"certVerifyError,omitempty"`
	HandshakeMs     int64  `json:"handshakeMs"`
	Error           string `json:"error,omitempty"`
	Summary         string `json:"summary"`
}

const (
	// TLCPVersion11 is the GB/T 38636-2020 / GM/T 0024-2014 TLCP 1.1 wire protocol version (0x0101).
	TLCPVersion11 uint16 = 0x0101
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
