package report

import (
	"fmt"
	"strings"
)

// SupportedPolicies enumerates explicit named audit policy profiles supported by --policy.
// Note: Audit Policies (5 profiles) are distinct from Declarative Recipe Policies (7 profiles: 4 international + 3 GM/T).
var SupportedPolicies = []string{"nist-ir-8547", "cnsa-2.0", "chrome-2027", "gmt-tlcp", "gmt-pqc-dual"}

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
	case "nist-ir-8547", "cnsa-2.0", "chrome-2027", "gmt-tlcp", "gmt-pqc-dual":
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

// canonicalFIPSMLKEM768OrHigher matches exact canonical FIPS 203 ML-KEM groups/algorithms
// (deliberately excluding non-NIST hybrid constructions such as curveSM2MLKEM768 or sntrup761 — Codex P1-6).
var canonicalFIPSMLKEM768OrHigher = map[string]bool{
	"X25519MLKEM768":     true,
	"SECP256R1MLKEM768":  true,
	"SECP384R1MLKEM1024": true,
	"MLKEM768":           true,
	"ML-KEM-768":         true,
	"MLKEM1024":          true,
	"ML-KEM-1024":        true,
}

// canonicalCNSAMLKEM1024 matches exact CNSA 2.0 Category 5 ML-KEM-1024 groups/algorithms.
var canonicalCNSAMLKEM1024 = map[string]bool{
	"SECP384R1MLKEM1024": true,
	"MLKEM1024":          true,
	"ML-KEM-1024":        true,
}

// canonicalGMTransportSuites matches exact GB/T 38636 TLCP 1.1 (both IANA/wire underscore names
// and Tongsuo/OpenSSL hyphenated names) and IETF RFC 8998 SM4/SM3 cipher suites.
var canonicalGMTransportSuites = map[string]bool{
	"ECC_SM4_GCM_SM3":       true,
	"ECC_SM4_CBC_SM3":       true,
	"ECDHE_SM4_GCM_SM3":     true,
	"ECDHE_SM4_CBC_SM3":     true,
	"ECC-SM2-SM4-GCM-SM3":   true,
	"ECC-SM2-SM4-CBC-SM3":   true,
	"ECDHE-SM2-SM4-GCM-SM3": true,
	"ECDHE-SM2-SM4-CBC-SM3": true,
	"TLS_SM4_GCM_SM3":       true,
	"TLS_SM4_CCM_SM3":       true,
}

// canonicalGMHybridPQC matches Tongsuo 8.5+ experimental SM2+ML-KEM hybrid key exchange.
var canonicalGMHybridPQC = map[string]bool{
	"CURVESM2MLKEM768": true,
}

func hasExactCanonicalAlgorithm(algs []string, allow map[string]bool) bool {
	for _, raw := range algs {
		tok := strings.ToUpper(strings.TrimSpace(raw))
		if allow[tok] {
			return true
		}
		if idx := strings.IndexByte(tok, ' '); idx > 0 {
			if allow[strings.TrimSpace(tok[:idx])] {
				return true
			}
		}
	}
	return false
}

func isLiveProtocolEndpoint(f *AuditFinding) bool {
	if f == nil {
		return false
	}
	cat := strings.ToLower(strings.TrimSpace(f.Category))
	return strings.HasPrefix(cat, "live endpoint")
}

func evaluateFindingPolicy(f *AuditFinding, policy string) string {
	hasMLKEM768OrHigher := hasExactCanonicalAlgorithm(f.AlgorithmsFound, canonicalFIPSMLKEM768OrHigher)
	hasCNSA1024 := hasExactCanonicalAlgorithm(f.AlgorithmsFound, canonicalCNSAMLKEM1024)
	hasGMSuite := hasExactCanonicalAlgorithm(f.AlgorithmsFound, canonicalGMTransportSuites)
	hasGMHybridPQC := hasExactCanonicalAlgorithm(f.AlgorithmsFound, canonicalGMHybridPQC)

	switch policy {
	case "nist-ir-8547":
		// Scoped KEX evaluation for NIST IR 8547 (Oct 2026):
		// Only a completed live negotiation (`EvidenceKind == "negotiated"`) observing an exact
		// FIPS 203 ML-KEM group (excluding curveSM2MLKEM768 / sntrup761) earns "compliant".
		if f.EvidenceKind == "negotiated" && f.EvidenceState == "observed_live" && hasMLKEM768OrHigher {
			return "compliant"
		}
		if f.EvidenceState == "classical_only" && (f.EvidenceKind == "configured" || f.EvidenceKind == "advertised" || f.EvidenceKind == "negotiated") {
			return "non_compliant"
		}
		return "unknown"

	case "cnsa-2.0":
		// Scoped KEX evaluation for NSA CNSA 2.0 (mandates ML-KEM-1024 / Category 5).
		// Only live negotiated FIPS ML-KEM-1024 earns "compliant"; non-NIST hybrids like curveSM2MLKEM768 stay "unknown".
		if f.EvidenceKind == "negotiated" {
			if f.EvidenceState == "observed_live" && hasCNSA1024 {
				return "compliant"
			}
			if f.EvidenceState == "observed_live" && hasMLKEM768OrHigher {
				return "non_compliant"
			}
			if f.EvidenceState == "classical_only" {
				return "non_compliant"
			}
		}
		if f.EvidenceState == "classical_only" && (f.EvidenceKind == "configured" || f.EvidenceKind == "advertised") {
			return "non_compliant"
		}
		return "unknown"

	case "chrome-2027":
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

	case "gmt-tlcp":
		// Scoped technical transport evaluation for GB/T 39786-2021 / GM/T 0115-2021 (Codex P0-1):
		// - NEVER mark local unverified PEM files, kernel /proc/crypto drivers, or static binaries as "compliant".
		// - ONLY a completed live negotiated GM/T transport handshake with verified certificate chain earns "compliant"
		//   (and represents single-endpoint server-side transport verification, NOT full system MiPing certification).
		if isLiveProtocolEndpoint(f) && f.EvidenceKind == "negotiated" {
			if hasGMSuite {
				if f.CertVerifyStatus == "verified" {
					return "compliant"
				}
				return "unknown"
			}
			// Explicitly probed non-GM live TLS endpoint under --policy gmt-tlcp
			if !strings.Contains(strings.ToLower(f.Category), "ssh") {
				return "non_compliant"
			}
			return "unknown"
		}
		// Static SM2 dual-cert check: only mark explicit structural/role violations as non_compliant;
		// structurally valid but cryptographically unverified PEM files stay "unknown" (Codex P0-1).
		if strings.EqualFold(strings.TrimSpace(f.Category), "GM/T Certificate") {
			if f.EvidenceState == "classical_only" || strings.Contains(strings.ToLower(f.EvidenceLabel), "invalid") || strings.Contains(strings.ToLower(f.EvidenceLabel), "violation") {
				return "non_compliant"
			}
			return "unknown"
		}
		return "unknown"

	case "gmt-pqc-dual":
		// Strict dual-requirement transport policy (Codex P1-3):
		// - ONLY a live negotiated endpoint with BOTH GM/T transport cipher suite AND SM2+ML-KEM hybrid PQC
		//   AND verified certificates earns "compliant" (explicitly marked experimental hybrid, not NGCC standard).
		// - Classical GM/T (TLCP/RFC 8998 without PQC) and international-only FIPS ML-KEM both remain "unknown"
		//   so single-track endpoints are never falsely marked dual-track compliant.
		// - Live non-GM classical-only TLS endpoints or invalid SM2 certs are marked "non_compliant".
		if isLiveProtocolEndpoint(f) && f.EvidenceKind == "negotiated" {
			if hasGMSuite && hasGMHybridPQC {
				if f.CertVerifyStatus == "verified" {
					return "compliant"
				}
				return "unknown"
			}
			if hasGMSuite || hasMLKEM768OrHigher {
				return "unknown"
			}
			if !strings.Contains(strings.ToLower(f.Category), "ssh") {
				return "non_compliant"
			}
			return "unknown"
		}
		if strings.EqualFold(strings.TrimSpace(f.Category), "GM/T Certificate") {
			if f.EvidenceState == "classical_only" || strings.Contains(strings.ToLower(f.EvidenceLabel), "invalid") || strings.Contains(strings.ToLower(f.EvidenceLabel), "violation") {
				return "non_compliant"
			}
			return "unknown"
		}
		return "unknown"

	default:
		return "unknown"
	}
}
