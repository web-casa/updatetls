package host

import (
	"fmt"
	"strconv"
	"strings"
)

// WindowsRegistryVersion holds raw values read from
// HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion.
type WindowsRegistryVersion struct {
	ProductName      string
	CurrentBuild     string
	UBR              uint32
	HasUBR           bool
	DisplayVersion   string
	InstallationType string // "Server", "Server Core", "Client", etc.
	EditionID        string
}

// WindowsVersionInfo is the classified, evidence-grounded OS metadata for a Windows host.
type WindowsVersionInfo struct {
	ProductName           string `json:"productName"`
	BuildNumber           int    `json:"buildNumber"`
	UBR                   uint32 `json:"ubr,omitempty"`
	HasUBR                bool   `json:"hasUbr,omitempty"`
	DisplayVersion        string `json:"displayVersion,omitempty"`
	InstallationType      string `json:"installationType,omitempty"`
	IsServer              bool   `json:"isServer"`
	NormalizedID          string `json:"normalizedId"`          // e.g. "windows-server-2025", "windows-server-2022", "windows-11-24h2", "windows-unknown"
	PrettyName            string `json:"prettyName"`            // Human-readable OS name with build.ubr
	SupportsTLS13         bool   `json:"supportsTls13"`         // Native Schannel TLS 1.3 availability
	TLS13DefaultEnabled   bool   `json:"tls13DefaultEnabled"`   // Whether Schannel enables TLS 1.3 by default
	LegacyTLS10DefaultOn  bool   `json:"legacyTls10DefaultOn"`  // Whether OS historically left TLS 1.0/1.1 enabled by default
	SchannelPQCCapability string `json:"schannelPqcCapability"` // "supported" | "unsupported" | "unknown"
	SchannelPQCRationale  string `json:"schannelPqcRationale"`
	EOLWarning            string `json:"eolWarning,omitempty"`
}

// Known Server 2025 UBR threshold where Microsoft documented TLS 1.3 hybrid PQC availability
// (e.g., KB5099536 / 26100.33158). Lower or unknown UBR values remain "unknown" until verified.
const server2025KnownPQCMinUBR uint32 = 33158

// ClassifyWindowsVersion classifies a Windows host using explicit Build ranges, InstallationType,
// and UBR thresholds rather than blindly extrapolating future builds or trusting ProductName alone.
func ClassifyWindowsVersion(raw WindowsRegistryVersion) WindowsVersionInfo {
	build, _ := strconv.Atoi(strings.TrimSpace(raw.CurrentBuild))
	instLower := strings.ToLower(strings.TrimSpace(raw.InstallationType))
	prodLower := strings.ToLower(strings.TrimSpace(raw.ProductName))
	isServer := strings.Contains(instLower, "server") || strings.Contains(prodLower, "server")

	info := WindowsVersionInfo{
		ProductName:      strings.TrimSpace(raw.ProductName),
		BuildNumber:      build,
		UBR:              raw.UBR,
		HasUBR:           raw.HasUBR,
		DisplayVersion:   strings.TrimSpace(raw.DisplayVersion),
		InstallationType: strings.TrimSpace(raw.InstallationType),
		IsServer:         isServer,
		NormalizedID:     "windows-unknown",
	}

	buildLabel := fmt.Sprintf("Build %d", build)
	if build > 0 && raw.HasUBR {
		buildLabel = fmt.Sprintf("Build %d.%d", build, raw.UBR)
	}

	switch {
	case build <= 0:
		info.PrettyName = "Windows (unknown build)"
		info.SchannelPQCCapability = "unknown"
		info.SchannelPQCRationale = "Unable to read CurrentBuildNumber from Windows registry."

	case build < 14393:
		info.NormalizedID = "windows-legacy-eol"
		if isServer {
			info.PrettyName = fmt.Sprintf("Windows Server Legacy (%s)", buildLabel)
		} else {
			info.PrettyName = fmt.Sprintf("Windows Legacy (%s)", buildLabel)
		}
		info.SupportsTLS13 = false
		info.LegacyTLS10DefaultOn = true
		info.SchannelPQCCapability = "unsupported"
		info.SchannelPQCRationale = "End-of-life Windows release without native Schannel TLS 1.3 or ML-KEM support."
		info.EOLWarning = "Operating system is End-of-Life and below Go 1.27 minimum runtime support (Windows 10 / Server 2016)."

	case build == 14393:
		if isServer {
			info.NormalizedID = "windows-server-2016"
			info.PrettyName = fmt.Sprintf("Windows Server 2016 (%s)", buildLabel)
			info.EOLWarning = "Windows Server 2016 mainstream support ended; extended support ends Jan 2027."
		} else {
			info.NormalizedID = "windows-10"
			info.PrettyName = fmt.Sprintf("Windows 10 1607 (%s)", buildLabel)
		}
		info.SupportsTLS13 = false
		info.LegacyTLS10DefaultOn = true
		info.SchannelPQCCapability = "unsupported"
		info.SchannelPQCRationale = "Windows Server 2016 / Win10 1607 Schannel supports up to TLS 1.2 only; native ML-KEM is unavailable (use an external PQC reverse proxy or upgrade OS)."

	case build == 17763:
		if isServer {
			info.NormalizedID = "windows-server-2019"
			info.PrettyName = fmt.Sprintf("Windows Server 2019 (%s)", buildLabel)
		} else {
			info.NormalizedID = "windows-10"
			info.PrettyName = fmt.Sprintf("Windows 10 1809 (%s)", buildLabel)
		}
		info.SupportsTLS13 = false
		info.LegacyTLS10DefaultOn = true
		info.SchannelPQCCapability = "unsupported"
		info.SchannelPQCRationale = "Windows Server 2019 / Win10 1809 Schannel lacks production TLS 1.3 and native ML-KEM support; standalone Go/OpenSSL/Caddy services on this host are audited separately."

	case build >= 18362 && build <= 19045:
		info.NormalizedID = "windows-10"
		ver := info.DisplayVersion
		if ver == "" {
			ver = "22H2"
		}
		info.PrettyName = fmt.Sprintf("Windows 10 %s (%s)", ver, buildLabel)
		info.SupportsTLS13 = false
		info.LegacyTLS10DefaultOn = true
		info.SchannelPQCCapability = "unsupported"
		info.SchannelPQCRationale = "Windows 10 Schannel does not provide production TLS 1.3 or native ML-KEM key exchange."
		info.EOLWarning = "Windows 10 consumer/general servicing reached End-of-Support (Oct 2025; LTSC/ESU editions vary)."

	case build == 20348:
		info.NormalizedID = "windows-server-2022"
		info.PrettyName = fmt.Sprintf("Windows Server 2022 (%s)", buildLabel)
		info.SupportsTLS13 = true
		info.TLS13DefaultEnabled = true
		info.LegacyTLS10DefaultOn = false
		info.SchannelPQCCapability = "unsupported"
		info.SchannelPQCRationale = "Windows Server 2022 supports native Schannel TLS 1.3, but does not include native CNG/Schannel ML-KEM hybrid key exchange."

	case build >= 22000 && build <= 22631:
		// Registry ProductName on Windows 11 often still reads "Windows 10 Pro"; Build >= 22000 is authoritative.
		info.NormalizedID = "windows-11"
		ver := info.DisplayVersion
		if ver == "" {
			ver = "21H2-23H2"
		}
		info.PrettyName = fmt.Sprintf("Windows 11 %s (%s)", ver, buildLabel)
		info.SupportsTLS13 = true
		info.TLS13DefaultEnabled = true
		info.LegacyTLS10DefaultOn = false
		info.SchannelPQCCapability = "unsupported"
		info.SchannelPQCRationale = "Windows 11 21H2-23H2 supports TLS 1.3 in Schannel, but native ML-KEM PQC support requires newer 24H2/25H2 servicing updates."

	case build == 26100:
		info.SupportsTLS13 = true
		info.TLS13DefaultEnabled = true
		info.LegacyTLS10DefaultOn = false
		if isServer {
			info.NormalizedID = "windows-server-2025"
			info.PrettyName = fmt.Sprintf("Windows Server 2025 (%s)", buildLabel)
			if raw.HasUBR && raw.UBR >= server2025KnownPQCMinUBR {
				info.SchannelPQCCapability = "supported"
				info.SchannelPQCRationale = fmt.Sprintf("Windows Server 2025 %s meets known cumulative update threshold (UBR >= %d) for CNG/Schannel hybrid ML-KEM; curves remain opt-in via Enable-TlsEccCurve or GPO.", buildLabel, server2025KnownPQCMinUBR)
			} else {
				info.SchannelPQCCapability = "unknown"
				info.SchannelPQCRationale = fmt.Sprintf("Windows Server 2025 %s detected, but UBR is missing or below the documented PQC update threshold (%d); verify installed cumulative updates, Get-TlsEccCurve, or live handshake.", buildLabel, server2025KnownPQCMinUBR)
			}
		} else {
			info.NormalizedID = "windows-11-24h2"
			info.PrettyName = fmt.Sprintf("Windows 11 24H2 (%s)", buildLabel)
			info.SchannelPQCCapability = "unknown"
			info.SchannelPQCRationale = fmt.Sprintf("Windows 11 24H2 (%s) supports TLS 1.3; native Schannel ML-KEM availability depends on installed CNG/SymCrypt updates and explicit curve policy.", buildLabel)
		}

	case build == 26200:
		info.SupportsTLS13 = true
		info.TLS13DefaultEnabled = true
		info.LegacyTLS10DefaultOn = false
		if isServer {
			info.NormalizedID = "windows-server-26200"
			info.PrettyName = fmt.Sprintf("Windows Server (%s)", buildLabel)
		} else {
			info.NormalizedID = "windows-11-25h2"
			info.PrettyName = fmt.Sprintf("Windows 11 25H2 (%s)", buildLabel)
		}
		info.SchannelPQCCapability = "unknown"
		info.SchannelPQCRationale = fmt.Sprintf("Windows %s supports TLS 1.3; confirm native Schannel ML-KEM availability via Get-TlsEccCurve or live handshake.", buildLabel)

	case build >= 29000 && isServer && strings.Contains(strings.ToLower(info.ProductName), "2028"):
		info.NormalizedID = "windows-server-2028"
		info.PrettyName = fmt.Sprintf("%s (%s)", info.ProductName, buildLabel)
		info.SupportsTLS13 = true
		info.TLS13DefaultEnabled = true
		info.LegacyTLS10DefaultOn = false
		info.SchannelPQCCapability = "supported"
		info.SchannelPQCRationale = fmt.Sprintf("Windows Server 2028 (%s) supports TLS 1.3 and native CNG/Schannel hybrid ML-KEM; confirm active curve policy via Get-TlsEccCurve or live handshake.", buildLabel)

	default:
		// Do not blindly extrapolate unknown future builds (Codex P2).
		info.NormalizedID = "windows-unknown"
		if info.ProductName != "" {
			info.PrettyName = fmt.Sprintf("%s (%s)", info.ProductName, buildLabel)
		} else {
			info.PrettyName = fmt.Sprintf("Windows (%s)", buildLabel)
		}
		info.SupportsTLS13 = build > 20348
		info.TLS13DefaultEnabled = build > 20348
		info.SchannelPQCCapability = "unknown"
		info.SchannelPQCRationale = fmt.Sprintf("Unmapped Windows build (%s); native Schannel PQC capability cannot be assumed from build number alone.", buildLabel)
	}

	return info
}
