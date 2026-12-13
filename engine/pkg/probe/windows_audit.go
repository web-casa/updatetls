package probe

import (
	"fmt"
	"strings"

	"github.com/updatetls/updatetls/engine/pkg/host"
	"github.com/updatetls/updatetls/engine/pkg/report"
)

func buildWindowsSchannelFinding(snap host.WindowsSchannelSnapshot) AuditFinding {
	eval := host.EvaluateWindowsSchannel(snap)
	algos := make([]string, 0, len(eval.HybridPQCCurves)+len(eval.PurePQCCurves))
	algos = append(algos, eval.HybridPQCCurves...)
	algos = append(algos, eval.PurePQCCurves...)

	detailParts := []string{
		fmt.Sprintf("os=%s", snap.OS.PrettyName),
		fmt.Sprintf("normalized=%s", snap.OS.NormalizedID),
		fmt.Sprintf("curve_source=%s", eval.CurveSource),
		fmt.Sprintf("tls13=%s", eval.TLS13Effective),
		fmt.Sprintf("legacy_tls10_11=%s", eval.LegacyTLSRisk),
	}
	if snap.OS.EOLWarning != "" {
		detailParts = append(detailParts, "eol="+snap.OS.EOLWarning)
	}

	confidence := "high"
	if eval.EvidenceState == "unknown" {
		confidence = "low"
	} else if eval.EvidenceType == "package_version" {
		confidence = "medium"
	}

	evLabel := "Schannel Policy Inspected (Verify Live)"
	evKind := "unknown"
	switch eval.EvidenceState {
	case "configured":
		evLabel = "Schannel PQC Curves Configured"
		evKind = "configured"
	case "capable":
		evLabel = "Schannel ML-KEM Capable (Opt-In Curve Policy)"
		evKind = "configured"
	case "classical_only":
		evLabel = "Classical Only (Schannel Lacks ML-KEM)"
		evKind = "configured"
	}

	f := AuditFinding{
		ID:              "win-schannel-pqc",
		Category:        "crypto_policy",
		Name:            "Windows Schannel / CNG TLS 1.3 & PQC Policy",
		Version:         snap.OS.PrettyName,
		Source:          "HKLM\\...\\SCHANNEL & SSL\\00010002",
		EvidenceState:   eval.EvidenceState,
		EvidenceKind:    evKind,
		EvidenceLabel:   evLabel,
		Method:          "Read-only Windows Registry inspection (SCHANNEL & CNG SSL\\00010002)",
		Confidence:      confidence,
		AlgorithmsFound: algos,
		Summary:         eval.Summary,
		EvidenceDetail:  strings.Join(detailParts, "; "),
		Limitations:     strings.Join(eval.Limitations, " "),
		Remediation:     eval.Remediation,
		EvidenceModel: &report.FindingEvidenceModel{
			Asset: report.FindingAsset{
				Type:    "system_policy",
				Product: "windows-schannel",
				Runtime: snap.OS.NormalizedID,
			},
			Capability: report.FindingCapability{
				Status:     eval.CapabilityStatus,
				Scope:      "config",
				Algorithms: algos,
			},
			Activation: report.FindingActivation{
				Status: eval.ActivationStatus,
			},
			Evidence: report.FindingEvidence{
				Type:       eval.EvidenceType,
				Confidence: confidence,
			},
			Verification: report.FindingVerification{
				Status: "not_tested",
			},
			PolicyResult: "unknown",
		},
	}
	return f
}

func appendWindowsSchannelFinding(rep *HostAuditReport) {
	if rep == nil {
		return
	}
	snap, _ := host.CollectWindowsSchannelSnapshot()
	rep.Findings = append(rep.Findings, buildWindowsSchannelFinding(snap))
	if snap.OS.EOLWarning != "" {
		rep.Warnings = append(rep.Warnings, snap.OS.EOLWarning)
	}
}
