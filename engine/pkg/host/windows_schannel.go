package host

import (
	"fmt"
	"strings"
)

// RegistryDWordState preserves 3-layer registry semantics: missing vs explicit value vs error/invalid type.
type RegistryDWordState struct {
	State string `json:"state"` // "missing" | "value" | "error" | "invalid_type"
	Value uint32 `json:"value,omitempty"`
	Err   string `json:"err,omitempty"`
}

// CurveListSnapshot holds raw ECC/PQC curve policy data from either GPO or local SSL\00010002.
type CurveListSnapshot struct {
	Source     string   `json:"source"` // "gpo" | "local" | "none"
	Present    bool     `json:"present"`
	RawType    string   `json:"rawType,omitempty"` // "REG_MULTI_SZ" | "REG_SZ" | "other"
	Curves     []string `json:"curves,omitempty"`
	ParseError string   `json:"parseError,omitempty"`
}

// WindowsSchannelSnapshot captures read-only Windows Schannel & CNG SSL registry state.
type WindowsSchannelSnapshot struct {
	OS                           WindowsVersionInfo
	PolicyCurves                 CurveListSnapshot
	LocalCurves                  CurveListSnapshot
	TLS13ServerEnabled           RegistryDWordState
	TLS13ServerDisabledByDefault RegistryDWordState
	TLS10ServerEnabled           RegistryDWordState
	TLS10ServerDisabledByDefault RegistryDWordState
	TLS11ServerEnabled           RegistryDWordState
	TLS11ServerDisabledByDefault RegistryDWordState
}

// WindowsSchannelAssessment is the normalized, evidence-strict evaluation of Windows Schannel PQC readiness.
type WindowsSchannelAssessment struct {
	EvidenceState      string   `json:"evidenceState"`      // "configured" | "capable" | "classical_only" | "unknown"
	CapabilityStatus   string   `json:"capabilityStatus"`   // "supported" | "unsupported" | "unknown"
	ActivationStatus   string   `json:"activationStatus"`   // "enabled" | "disabled" | "unknown"
	EvidenceType       string   `json:"evidenceType"`       // "config_file" | "package_version" | "unknown"
	CurveSource        string   `json:"curveSource"`        // "gpo" | "local" | "os_default" | "invalid"
	HybridPQCCurves    []string `json:"hybridPqcCurves,omitempty"`
	PurePQCCurves      []string `json:"purePqcCurves,omitempty"`
	TLS13Effective     string   `json:"tls13Effective"`     // "explicitly_enabled" | "os_default_inferred" | "explicitly_disabled" | "unsupported" | "unknown"
	LegacyTLSRisk      string   `json:"legacyTlsRisk"`      // "explicitly_enabled" | "os_default_may_be_enabled" | "explicitly_disabled" | "os_default_disabled"
	Summary            string   `json:"summary"`
	Limitations        []string `json:"limitations,omitempty"`
	Remediation        string   `json:"remediation"`
}

// ParseEccCurveRaw parses Windows SSL\00010002 EccCurves supporting REG_MULTI_SZ and unexpected REG_SZ
// (comma/newline/semicolon separated), reporting invalid types explicitly instead of silently dropping them.
func ParseEccCurveRaw(rawType string, multi []string, single string) ([]string, string) {
	switch rawType {
	case "REG_MULTI_SZ":
		out := make([]string, 0, len(multi))
		for _, item := range multi {
			for _, tok := range splitCurveTokens(item) {
				out = append(out, tok)
			}
		}
		if len(out) == 0 {
			return nil, "EccCurves REG_MULTI_SZ value is empty"
		}
		return out, ""
	case "REG_SZ":
		out := splitCurveTokens(single)
		if len(out) == 0 {
			return nil, "EccCurves REG_SZ value is empty or malformed"
		}
		return out, ""
	case "":
		return nil, ""
	default:
		return nil, fmt.Sprintf("unsupported EccCurves registry value type %q", rawType)
	}
}

func splitCurveTokens(s string) []string {
	cleaned := strings.ReplaceAll(s, "\r\n", "\n")
	cleaned = strings.ReplaceAll(cleaned, ";", ",")
	cleaned = strings.ReplaceAll(cleaned, "\n", ",")
	parts := strings.Split(cleaned, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		t := strings.TrimSpace(p)
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

func classifyWindowsPQCCurve(name string) (canonical string, kind string) {
	norm := strings.ToUpper(strings.TrimSpace(name))
	norm = strings.ReplaceAll(norm, "-", "_")
	switch norm {
	case "X25519_MLKEM768", "X25519MLKEM768":
		return "X25519MLKEM768", "hybrid"
	case "SECP256R1_MLKEM768", "SECP256R1MLKEM768", "P256_MLKEM768":
		return "SecP256r1MLKEM768", "hybrid"
	case "SECP384R1_MLKEM1024", "SECP384R1MLKEM1024", "P384_MLKEM1024":
		return "SecP384r1MLKEM1024", "hybrid"
	case "MLKEM512", "ML_KEM_512":
		return "MLKEM512", "pure"
	case "MLKEM768", "ML_KEM_768":
		return "MLKEM768", "pure"
	case "MLKEM1024", "ML_KEM_1024":
		return "MLKEM1024", "pure"
	default:
		return "", ""
	}
}

func evalTLS13Effective(osInfo WindowsVersionInfo, enabled, disabledByDef RegistryDWordState) string {
	if !osInfo.SupportsTLS13 {
		return "unsupported"
	}
	if enabled.State == "error" || enabled.State == "invalid_type" || disabledByDef.State == "error" || disabledByDef.State == "invalid_type" {
		return "unknown"
	}
	if enabled.State == "value" && enabled.Value == 0 {
		return "explicitly_disabled"
	}
	if disabledByDef.State == "value" && disabledByDef.Value == 1 {
		return "explicitly_disabled"
	}
	if enabled.State == "value" && enabled.Value == 1 {
		return "explicitly_enabled"
	}
	if osInfo.TLS13DefaultEnabled {
		return "os_default_inferred"
	}
	return "unknown"
}

func evalLegacyTLSRisk(osInfo WindowsVersionInfo, t10En, t10Dis, t11En, t11Dis RegistryDWordState) string {
	isExplicitlyOn := func(en, dis RegistryDWordState) bool {
		return (en.State == "value" && en.Value == 1) && !(dis.State == "value" && dis.Value == 1)
	}
	isExplicitlyOff := func(en, dis RegistryDWordState) bool {
		return (en.State == "value" && en.Value == 0) || (dis.State == "value" && dis.Value == 1)
	}
	if isExplicitlyOn(t10En, t10Dis) || isExplicitlyOn(t11En, t11Dis) {
		return "explicitly_enabled"
	}
	if isExplicitlyOff(t10En, t10Dis) && isExplicitlyOff(t11En, t11Dis) {
		return "explicitly_disabled"
	}
	if osInfo.LegacyTLS10DefaultOn {
		return "os_default_may_be_enabled"
	}
	return "os_default_disabled"
}

// EvaluateWindowsSchannel computes an evidence-strict Schannel assessment separating OS capability,
// registry/GPO configuration, TLS 1.3 prerequisite, and legacy TLS 1.0/1.1 posture.
func EvaluateWindowsSchannel(snap WindowsSchannelSnapshot) WindowsSchannelAssessment {
	res := WindowsSchannelAssessment{
		CapabilityStatus: snap.OS.SchannelPQCCapability,
		ActivationStatus: "unknown",
		EvidenceType:     "package_version",
		CurveSource:      "os_default",
		TLS13Effective:   evalTLS13Effective(snap.OS, snap.TLS13ServerEnabled, snap.TLS13ServerDisabledByDefault),
		LegacyTLSRisk:    evalLegacyTLSRisk(snap.OS, snap.TLS10ServerEnabled, snap.TLS10ServerDisabledByDefault, snap.TLS11ServerEnabled, snap.TLS11ServerDisabledByDefault),
	}

	// Determine effective curve list: GPO takes precedence over local SSL\00010002.
	var activeCurves CurveListSnapshot
	if snap.PolicyCurves.Present {
		activeCurves = snap.PolicyCurves
		res.CurveSource = "gpo"
	} else if snap.LocalCurves.Present {
		activeCurves = snap.LocalCurves
		res.CurveSource = "local"
	}

	if activeCurves.Present && activeCurves.ParseError != "" {
		res.CurveSource = "invalid"
		res.EvidenceState = "unknown"
		res.ActivationStatus = "unknown"
		res.EvidenceType = "unknown"
		res.Summary = fmt.Sprintf("Windows Schannel EccCurves policy (%s) could not be parsed cleanly: %s.", activeCurves.Source, activeCurves.ParseError)
		res.Limitations = append(res.Limitations, "Registry EccCurves format error prevented reliable PQC activation determination.")
		res.Remediation = "Verify HKLM\\SOFTWARE\\Policies\\Microsoft\\Cryptography\\Configuration\\SSL\\00010002 EccCurves format (REG_MULTI_SZ) and validate with Get-TlsEccCurve."
		return res
	}

	seenHyb := map[string]bool{}
	seenPure := map[string]bool{}
	for _, c := range activeCurves.Curves {
		canon, kind := classifyWindowsPQCCurve(c)
		if kind == "hybrid" && !seenHyb[canon] {
			seenHyb[canon] = true
			res.HybridPQCCurves = append(res.HybridPQCCurves, canon)
		} else if kind == "pure" && !seenPure[canon] {
			seenPure[canon] = true
			res.PurePQCCurves = append(res.PurePQCCurves, canon)
		}
	}

	hasConfiguredPQC := len(res.HybridPQCCurves) > 0 || len(res.PurePQCCurves) > 0

	// Unsupported OS (Server 2016/2019/2022, Win10, Win11 <= 23H2)
	if snap.OS.SchannelPQCCapability == "unsupported" {
		res.EvidenceState = "classical_only"
		res.ActivationStatus = "disabled"
		res.Summary = snap.OS.SchannelPQCRationale
		if hasConfiguredPQC {
			res.Limitations = append(res.Limitations, fmt.Sprintf("PQC curve names (%s) exist in registry (%s), but this OS build lacks native Schannel ML-KEM support.", strings.Join(append(res.HybridPQCCurves, res.PurePQCCurves...), ", "), res.CurveSource))
		}
		if res.LegacyTLSRisk == "explicitly_enabled" || res.LegacyTLSRisk == "os_default_may_be_enabled" {
			res.Limitations = append(res.Limitations, "Legacy TLS 1.0/1.1 may still be enabled in Schannel; explicitly disable TLS 1.0/1.1 Server protocols.")
		}
		res.Remediation = "Upgrade to Windows Server 2025 (with PQC servicing updates) for native Schannel ML-KEM, or terminate TLS 1.3 PQC in front of IIS using Nginx (OpenSSL 3.5+) or Caddy."
		return res
	}

	// TLS 1.3 explicitly disabled blocks PQC even on capable OS
	if res.TLS13Effective == "explicitly_disabled" {
		res.EvidenceState = "classical_only"
		res.ActivationStatus = "disabled"
		res.EvidenceType = "config_file"
		res.Summary = fmt.Sprintf("%s has Schannel TLS 1.3 Server explicitly disabled in registry; ML-KEM hybrid key exchange requires TLS 1.3.", snap.OS.PrettyName)
		res.Remediation = "Re-enable SCHANNEL\\Protocols\\TLS 1.3\\Server (Enabled=1, DisabledByDefault=0), configure Enable-TlsEccCurve -Name \"X25519_MLKEM768\" -Position 0, and reboot."
		return res
	}

	if hasConfiguredPQC {
		res.EvidenceState = "configured"
		res.ActivationStatus = "enabled"
		res.EvidenceType = "config_file"
		all := append([]string{}, res.HybridPQCCurves...)
		all = append(all, res.PurePQCCurves...)
		res.Summary = fmt.Sprintf("%s Schannel EccCurves (%s) includes PQC group(s): %s.", snap.OS.PrettyName, res.CurveSource, strings.Join(all, ", "))
		res.Limitations = append(res.Limitations, "Registry/GPO EccCurves configuration does not guarantee active negotiation until services/host are restarted and verified by a live TLS 1.3 handshake.")
		if snap.OS.SchannelPQCCapability == "unknown" {
			res.Limitations = append(res.Limitations, snap.OS.SchannelPQCRationale)
		}
		res.Remediation = "Confirm active negotiation with a local loopback TLS 1.3 handshake (updatetls probe --target https://127.0.0.1:443) and verify Get-TlsEccCurve after restart."
		return res
	}

	// No PQC curves configured in GPO or Local
	if snap.OS.SchannelPQCCapability == "supported" {
		res.EvidenceState = "capable"
		res.ActivationStatus = "disabled"
		res.EvidenceType = "package_version"
		res.Summary = fmt.Sprintf("%s meets known Schannel PQC update threshold, but no ML-KEM curve is enabled in GPO or local SSL\\00010002 EccCurves (Microsoft ships PQC curves disabled by default).", snap.OS.PrettyName)
		res.Remediation = "Run `Enable-TlsEccCurve -Name \"X25519_MLKEM768\" -Position 0` in elevated PowerShell (or deploy via GPO ECC Curve Order), restart affected services/host, and re-run `updatetls probe`."
		return res
	}

	res.EvidenceState = "unknown"
	res.ActivationStatus = "disabled"
	res.EvidenceType = "unknown"
	res.Summary = snap.OS.SchannelPQCRationale
	res.Limitations = append(res.Limitations, "No PQC curve configured in SSL\\00010002 and OS build/UBR alone cannot prove native Schannel ML-KEM support.")
	res.Remediation = "Install latest Windows cumulative updates, check `Get-TlsEccCurve`, enable `X25519_MLKEM768`, and verify with a live handshake."
	return res
}
