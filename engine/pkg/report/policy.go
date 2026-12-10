package report

import (
	"fmt"
	"strings"
)

// SupportedPolicies enumerates explicit named policy profiles supported by --policy.
var SupportedPolicies = []string{"nist-ir-8547", "cnsa-2.0", "chrome-2027"}

// ApplyPolicy evaluates every Finding's EvidenceModel.PolicyResult conservatively against an explicit named policy.
// When policyName is empty, PolicyResult stays "unknown" (never inventing compliance without an explicit policy).
func ApplyPolicy(r *HostAuditReport, policyName string) error {
	if r == nil {
		return nil
	}
	p := strings.ToLower(strings.TrimSpace(policyName))
	if p == "" {
		return nil
	}
	switch p {
	case "nist-ir-8547", "cnsa-2.0", "chrome-2027":
	default:
		return fmt.Errorf("unsupported policy %q (valid: %s)", policyName, strings.Join(SupportedPolicies, ", "))
	}

	r.EvaluatedPolicy = p
	r.PopulateEvidenceModels()

	for i := range r.Findings {
		f := &r.Findings[i]
		em := f.EvidenceModel
		if em == nil {
			continue
		}
		em.PolicyResult = evaluateFindingPolicy(f, p)
	}
	return nil
}

func evaluateFindingPolicy(f *AuditFinding, policy string) string {
	algsUpper := strings.ToUpper(strings.Join(f.AlgorithmsFound, " "))
	hasMLKEM768OrHigher := strings.Contains(algsUpper, "MLKEM768") ||
		strings.Contains(algsUpper, "ML-KEM-768") ||
		strings.Contains(algsUpper, "MLKEM1024") ||
		strings.Contains(algsUpper, "ML-KEM-1024")
	hasCNSA1024 := strings.Contains(algsUpper, "MLKEM1024") || strings.Contains(algsUpper, "ML-KEM-1024")

	switch policy {
	case "nist-ir-8547":
		// Scoped KEX evaluation for NIST IR 8547 (Oct 2026):
		// Only a completed live negotiation (`EvidenceKind == "negotiated"`) observing FIPS 203 ML-KEM
		// earns "compliant" (SSH unauthenticated KEXINIT advertisements stay "unknown" — Codex P1-2).
		if f.EvidenceKind == "negotiated" && f.EvidenceState == "observed_live" && hasMLKEM768OrHigher {
			return "compliant"
		}
		if f.EvidenceState == "classical_only" && (f.EvidenceKind == "configured" || f.EvidenceKind == "advertised" || f.EvidenceKind == "negotiated") {
			return "non_compliant"
		}
		return "unknown"

	case "cnsa-2.0":
		// Scoped KEX evaluation for NSA CNSA 2.0 (mandates ML-KEM-1024 / Category 5).
		// Only live negotiated ML-KEM-1024 earns "compliant"; negotiated non-1024 or classical fails.
		if f.EvidenceKind == "negotiated" {
			if f.EvidenceState == "observed_live" && hasCNSA1024 {
				return "compliant"
			}
			if f.EvidenceState == "observed_live" || f.EvidenceState == "classical_only" {
				return "non_compliant"
			}
		}
		if f.EvidenceState == "classical_only" && (f.EvidenceKind == "configured" || f.EvidenceKind == "advertised") {
			return "non_compliant"
		}
		return "unknown"

	case "chrome-2027":
		// Strictly evaluate from structured Chrome Root Store v45 trust-path analysis (never free-text prose).
		// Reserve definitive "non_compliant" for affected_all_paths (every verified Chrome path relies on a P-256 CA).
		// Keep affected_partial_paths (unaffected alternate path exists), observed_p256_ca (unverified/private CA),
		// and constrained_verified (requires CT/SCT evaluation) as "unknown" while preserving exact Chrome2027Status.
		switch strings.ToLower(strings.TrimSpace(f.Chrome2027Status)) {
		case "not_affected_verified", "not_affected":
			return "compliant"
		case "affected_all_paths", "affected":
			return "non_compliant"
		case "affected_partial_paths", "affected_some_paths", "observed_p256_ca", "constrained_verified", "unknown", "":
			return "unknown"
		default:
			return "unknown"
		}
	default:
		return "unknown"
	}
}
