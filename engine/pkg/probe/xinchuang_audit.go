package probe

import (
	"fmt"
	"strings"

	"github.com/updatetls/updatetls/engine/pkg/host"
	"github.com/updatetls/updatetls/engine/pkg/report"
	"github.com/updatetls/updatetls/engine/pkg/tlcp"
)

func buildGMKernelCryptoFinding(kc *host.KernelCryptoObservation) AuditFinding {
	var algs []string
	var details []string
	if len(kc.SM2Drivers) > 0 {
		algs = append(algs, "SM2")
		details = append(details, "sm2="+strings.Join(kc.SM2Drivers, ","))
	}
	if len(kc.SM3Drivers) > 0 {
		algs = append(algs, "SM3")
		details = append(details, "sm3="+strings.Join(kc.SM3Drivers, ","))
	}
	if len(kc.SM4Drivers) > 0 {
		algs = append(algs, "SM4")
		details = append(details, "sm4="+strings.Join(kc.SM4Drivers, ","))
	}
	if len(kc.ZUCDrivers) > 0 {
		algs = append(algs, "ZUC")
		details = append(details, "zuc="+strings.Join(kc.ZUCDrivers, ","))
	}
	if len(kc.SM4HWAccel) > 0 {
		details = append(details, "sm4_hw_accel="+strings.Join(kc.SM4HWAccel, ","))
	}
	if kc.Truncated {
		details = append(details, "truncated=true")
	}

	evState := "unknown"
	label := "No GM/T Kernel Drivers Observed"
	summary := "No selftest-passed GM/T (SM2/SM3/SM4/ZUC) non-internal kernel drivers were observed in /proc/crypto."
	if kc.GMKernelStatus == "available" {
		evState = "capable"
		label = "Kernel SM3+SM4 Drivers Registered"
		summary = fmt.Sprintf("Linux /proc/crypto reports selftest-passed GM/T kernel drivers (%s; provenance=%s). Kernel registration does NOT prove user-space TLS/TLCP activation or accredited commercial crypto certification.", strings.Join(algs, ", "), kc.Provenance)
	} else if kc.GMKernelStatus == "partial" {
		evState = "capable"
		label = "Partial GM/T Kernel Drivers Registered"
		summary = fmt.Sprintf("Linux /proc/crypto reports partial GM/T kernel drivers (%s; provenance=%s).", strings.Join(algs, ", "), kc.Provenance)
	}

	em := &report.FindingEvidenceModel{
		Asset: report.FindingAsset{
			Type:    "system_policy",
			Product: "linux-kernel-crypto-gmt",
			Runtime: kc.Provenance,
		},
		Capability: report.FindingCapability{
			Status:     "unknown",
			Scope:      "runtime",
			Algorithms: algs,
		},
		Activation:   report.FindingActivation{Status: "unknown"},
		Evidence:     report.FindingEvidence{Type: "runtime_maps", Confidence: "high"},
		Verification: report.FindingVerification{Status: "not_tested"},
		PolicyResult: "unknown",
	}
	if len(algs) > 0 {
		em.Capability.Status = "supported"
	}

	return AuditFinding{
		ID:              "kernel-crypto-gmt",
		Category:        "Kernel Crypto (GM/T)",
		Name:            "Linux /proc/crypto GM/T Drivers",
		Version:         kc.GMKernelStatus,
		EvidenceState:   evState,
		EvidenceKind:    "binary_capability",
		EvidenceLabel:   label,
		Method:          "Confined /proc/crypto GM/T driver scan (selftest=passed, internal=no)",
		Source:          "/proc/crypto",
		Confidence:      "high",
		Summary:         summary,
		EvidenceDetail:  strings.Join(details, " "),
		Limitations:     "Kernel /proc/crypto registrations prove kernel module availability only; they do NOT prove application TLCP/RFC 8998 usage or commercial cryptography product certification (MiPing DEV-01 requires manual review).",
		AlgorithmsFound: algs,
		Remediation:     "Verify live endpoints with `updatetls-tongsuo tlcp-probe` and verify formal commercial cryptography product certificates independently.",
		EvidenceModel:   em,
	}
}

func buildXinchuangHardwareFinding(x *report.XinchuangHostInfo) AuditFinding {
	var parts []string
	if x.CPUVendor != "" {
		parts = append(parts, "cpu="+x.CPUVendor)
	}
	if len(x.CPUFlagsGM) > 0 {
		parts = append(parts, "isa_flags="+strings.Join(x.CPUFlagsGM, ","))
	}
	if len(x.PKCS11Modules) > 0 {
		parts = append(parts, "pkcs11="+strings.Join(x.PKCS11Modules, ","))
	}
	if len(x.SDFMiddleware) > 0 {
		parts = append(parts, "sdf_middleware="+strings.Join(x.SDFMiddleware, ","))
	}
	if len(x.PCIAccelerators) > 0 {
		parts = append(parts, "pci="+strings.Join(x.PCIAccelerators, "; "))
	}
	if x.Truncated {
		parts = append(parts, "truncated=true")
	}

	ver := x.CPUVendor
	if ver == "" {
		ver = "read-only metadata"
	}

	em := &report.FindingEvidenceModel{
		Asset: report.FindingAsset{
			Type:    "system_policy",
			Product: "xinchuang-host-hardware",
			Runtime: x.Provenance,
		},
		Capability:   report.FindingCapability{Status: "inferred", Scope: "runtime", Algorithms: append([]string{}, x.CPUFlagsGM...)},
		Activation:   report.FindingActivation{Status: "unknown"},
		Evidence:     report.FindingEvidence{Type: "runtime_maps", Confidence: "medium"},
		Verification: report.FindingVerification{Status: "not_tested"},
		PolicyResult: "unknown",
	}

	return AuditFinding{
		ID:              "xinchuang-hw-presence",
		Category:        "Xinchuang Hardware (Read-Only)",
		Name:            "Xinchuang CPU / PKCS#11 / SDF / PCIe Presence",
		Version:         ver,
		EvidenceState:   "unknown",
		EvidenceKind:    "binary_capability",
		EvidenceLabel:   "Read-Only Presence Metadata (Manual Cert Check)",
		Method:          "Confined read-only /proc/cpuinfo, /etc/pkcs11/modules, libdir ReadDir & sys/devices PCI scan (zero dlopen)",
		Source:          "/proc/cpuinfo;/etc/pkcs11/modules;/sys/bus/pci/devices",
		Confidence:      "medium",
		Summary:         "Collected strictly read-only domestic CPU candidate, PKCS#11 module declarations, SDF/SKF middleware filenames, and PCIe crypto accelerator candidates without loading vendor libraries or touching keys/PINs.",
		EvidenceDetail:  strings.Join(parts, " | "),
		Limitations:     "Presence of domestic hardware or SDF/PKCS#11 libraries does NOT prove active application invocation or valid Commercial Cryptography Product Certification.",
		AlgorithmsFound: append([]string{}, x.CPUFlagsGM...),
		Remediation:     "Confirm hardware crypto modules hold valid OSCCA Commercial Cryptography Product Certificates and verify active service bindings separately.",
		EvidenceModel:   em,
	}
}

func inspectLocalGMCerts(signPath, encPath, caPath string) (AuditFinding, []string, error) {
	signPath = strings.TrimSpace(signPath)
	encPath = strings.TrimSpace(encPath)
	caPath = strings.TrimSpace(caPath)

	var (
		res *tlcp.DualCertCheckResult
		err error
	)
	if signPath != "" && encPath != "" {
		res, err = tlcp.CheckDualCertFiles(signPath, encPath, caPath)
	} else if signPath != "" {
		res, err = tlcp.CheckSingleCertFile(signPath, caPath)
	} else {
		res, err = tlcp.CheckSingleCertFile(encPath, caPath)
	}
	if err != nil {
		return AuditFinding{}, nil, err
	}

	var redactTerms []string
	collect := func(c *tlcp.GMCertInspection) {
		if c == nil {
			return
		}
		if c.Subject != "" {
			redactTerms = append(redactTerms, c.Subject)
		}
		if c.Issuer != "" {
			redactTerms = append(redactTerms, c.Issuer)
		}
	}
	collect(res.SignCert)
	collect(res.EncCert)
	collect(res.SingleCert)

	var algs []string
	algSet := map[string]bool{}
	addAlg := func(s string) {
		if s != "" && !algSet[s] {
			algSet[s] = true
			algs = append(algs, s)
		}
	}
	for _, c := range []*tlcp.GMCertInspection{res.SignCert, res.EncCert, res.SingleCert} {
		if c != nil {
			addAlg(c.PublicKeyAlg)
			addAlg(c.SignatureAlg)
		}
	}

	evState := "capable"
	label := "SM2 Dual-Cert Structure OK (Unverified Signature)"
	if res.SingleCert != nil {
		label = "SM2 Cert Structure OK (Unverified Signature)"
	}
	if !res.StructureValid || !res.RoleCompatible || (caPath != "" && res.ChainNameMatch != "matched") {
		evState = "classical_only"
		label = "SM2 Dual-Cert Violation / Invalid"
		if res.SingleCert != nil {
			label = "SM2 Cert Violation / Invalid"
		}
	}

	var detailParts []string
	detailParts = append(detailParts,
		fmt.Sprintf("structureValid=%v", res.StructureValid),
		fmt.Sprintf("roleCompatible=%v", res.RoleCompatible),
		"chainNameMatch="+res.ChainNameMatch,
		"cryptographicallyVerified=false",
	)
	if res.SignCert != nil {
		detailParts = append(detailParts, fmt.Sprintf("sign_alg=%s sign_ku=%s sign_subject=%s", res.SignCert.PublicKeyAlg, strings.Join(res.SignCert.KeyUsage, ","), res.SignCert.Subject))
	}
	if res.EncCert != nil {
		detailParts = append(detailParts, fmt.Sprintf("enc_alg=%s enc_ku=%s enc_subject=%s", res.EncCert.PublicKeyAlg, strings.Join(res.EncCert.KeyUsage, ","), res.EncCert.Subject))
	}
	if res.SingleCert != nil {
		detailParts = append(detailParts, fmt.Sprintf("leaf_alg=%s leaf_ku=%s leaf_subject=%s", res.SingleCert.PublicKeyAlg, strings.Join(res.SingleCert.KeyUsage, ","), res.SingleCert.Subject))
	}
	if len(res.Issues) > 0 {
		detailParts = append(detailParts, "issues="+strings.Join(res.Issues, "; "))
	}

	em := &report.FindingEvidenceModel{
		Asset: report.FindingAsset{
			Type:    "config",
			Product: "gm-certificate",
			Runtime: res.Profile,
		},
		Capability:   report.FindingCapability{Status: "inferred", Scope: "config", Algorithms: algs},
		Activation:   report.FindingActivation{Status: "unknown"},
		Evidence:     report.FindingEvidence{Type: "static_config", Confidence: "high"},
		Verification: report.FindingVerification{Status: "not_tested"},
		PolicyResult: "unknown",
	}

	return AuditFinding{
		ID:              "gm-dual-cert-static",
		Category:        "GM/T Certificate",
		Name:            res.Profile + " Static Check",
		Version:         strings.Join(algs, "/"),
		EvidenceState:   evState,
		EvidenceKind:    "configured",
		EvidenceLabel:   label,
		Method:          "Pure-Go fail-closed ASN.1 DER + SM2 curve-point & KeyUsage static check",
		Source:          "local-pem-file",
		Confidence:      "high",
		Summary:         res.Summary,
		EvidenceDetail:  strings.Join(detailParts, " "),
		Limitations:     res.CryptoVerifyNote,
		AlgorithmsFound: algs,
		Remediation:     "Ensure separate SM2 signing (digitalSignature) and encryption (keyEncipherment/keyAgreement) leaf certs, then verify live cryptographic handshakes via `updatetls-tongsuo tlcp-probe --strict --ca-file <ca.pem>`.",
		EvidenceModel:   em,
	}, redactTerms, nil
}
