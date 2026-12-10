package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/updatetls/updatetls/engine/pkg/probe/chromeroots"
)

const (
	ScanSchemaVersion = "updatetls.scan.v1"
	RulesVersion      = "updatetls.rules.2026-12-09.1"
)

type CertAnalysis struct {
	Depth               int    `json:"depth"`
	Role                string `json:"role"` // "leaf" | "intermediate_ca" | "root_ca" | "non_ca_extra"
	Subject             string `json:"subject"`
	Issuer              string `json:"issuer"`
	IsCA                bool   `json:"isCA"`
	PublicKeyAlgorithm  string `json:"publicKeyAlgorithm"`
	KeyDetail           string `json:"keyDetail"`
	SignatureAlgorithm  string `json:"signatureAlgorithm"`
	NotBefore           string `json:"notBefore"`
	NotAfter            string `json:"notAfter"`
	IsLeafP256          bool   `json:"isLeafP256"`
	IsAffectedP256CAKey bool   `json:"isAffectedP256CAKey"`
}

// VerifiedPathAnalysis captures one complete certificate chain verified against the embedded Chrome Root Store.
type VerifiedPathAnalysis struct {
	ChainIndex           int                               `json:"chainIndex"`
	RootSubject          string                            `json:"rootSubject"`
	RootKeyDetail        string                            `json:"rootKeyDetail"`
	HasAffectedP256CA    bool                              `json:"hasAffectedP256CA"`
	HasChromeConstraints bool                              `json:"hasChromeConstraints,omitempty"`
	ChromeConstraintNote string                            `json:"chromeConstraintNote,omitempty"`
	ConstraintEvaluation *chromeroots.ConstraintEvalResult `json:"constraintEvaluation,omitempty"`
	SCTVerification      *chromeroots.ChainSCTSummary      `json:"sctVerification,omitempty"`
	AffectedCAs          []string                          `json:"affectedCAs"`
	Certs                []CertAnalysis                    `json:"certs"`
}

type Chrome2027Assessment struct {
	// Status values:
	//   "affected_all_paths"      - all Chrome Root Store verified paths include an ECDSA P-256 CA
	//   "affected_partial_paths"  - some verified paths include a P-256 CA, while at least one non-P-256 path exists
	//   "constrained_verified"    - zero P-256 CAs found, but all verified roots carry unresolved Chrome trust constraints (e.g. unverified SCTs / unknown fields)
	//   "not_affected_verified"   - verified against Chrome Root Store anchor(s) with zero P-256 CAs and satisfied root constraints for Chrome 164
	//   "observed_p256_ca"        - Chrome trust path could not be built, but a P-256 CA was directly observed in served chain
	//   "unknown"                 - Chrome trust path could not be built (incomplete chain, untrusted root, or error)
	Status                       string                 `json:"status"`
	StatusLabel                  string                 `json:"statusLabel"`
	Summary                      string                 `json:"summary"`
	Caveat                       string                 `json:"caveat"`
	EvaluatedChromeVersion       string                 `json:"evaluatedChromeVersion,omitempty"`
	ChromeRootStoreVersion       string                 `json:"chromeRootStoreVersion"`
	ChromeRootStoreDate          string                 `json:"chromeRootStoreDate"`
	ChromeRootCount              int                    `json:"chromeRootCount"`
	ChromeVerifyError            string                 `json:"chromeVerifyError,omitempty"`
	LeafExpiresBeforeEnforcement bool                   `json:"leafExpiresBeforeEnforcement,omitempty"`
	LeafEnforcementNote          string                 `json:"leafEnforcementNote,omitempty"`
	VerifiedPathCount            int                    `json:"verifiedPathCount"`
	SafePathCount                int                    `json:"safePathCount"`
	ConstrainedPathCount         int                    `json:"constrainedPathCount"`
	AffectedPathCount            int                    `json:"affectedPathCount"`
	AffectedCAs                  []string               `json:"affectedCAs"`
	LeafIsP256                   bool                   `json:"leafIsP256"`
	LeafKeyDetail                string                 `json:"leafKeyDetail,omitempty"`
	LeafSignatureAlgorithm       string                 `json:"leafSignatureAlgorithm,omitempty"`
	VerifiedPaths                []VerifiedPathAnalysis `json:"verifiedPaths"`
	ServedChain                  []CertAnalysis         `json:"servedChain"`
}

// ScanDimensions separates default negotiation, hybrid PQC, pure PQC (MLKEM1024),
// classical client fallback, and authentication/trust chain into 5 independent axes.
type ScanDimensions struct {
	DefaultKex struct {
		Group string `json:"group"`
		Tier  string `json:"tier"` // "hybrid_pqc" | "pure_pqc" | "classical"
	} `json:"defaultKex"`
	HybridPQC struct {
		Supported bool   `json:"supported"`
		Group     string `json:"group,omitempty"`
	} `json:"hybridPqc"`
	PurePQC struct {
		Status string `json:"status"` // "supported" | "not_supported" | "probe_failed"
		Group  string `json:"group,omitempty"`
		Detail string `json:"detail,omitempty"`
	} `json:"purePqc"`
	ClassicalFallback struct {
		Supported bool   `json:"supported"`
		Group     string `json:"group,omitempty"`
		Detail    string `json:"detail,omitempty"`
	} `json:"classicalFallback"`
	Authentication struct {
		Type             string `json:"type"` // "classical_x509" | "mldsa_x509" | "unknown"
		LeafKeyDetail    string `json:"leafKeyDetail,omitempty"`
		LeafSigAlg       string `json:"leafSigAlg,omitempty"`
		Chrome2027Status string `json:"chrome2027Status"`
	} `json:"authentication"`
}

type ScanObservation struct {
	Schema        string `json:"schema"`
	RulesVersion  string `json:"rulesVersion"`
	ProbeEngine   string `json:"probeEngine"`
	ClientProfile string `json:"clientProfile"`
	ScannedAt     string `json:"scannedAt"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	ProtocolKind  string `json:"protocolKind"`
	PinnedIP      string `json:"pinnedIp"`
	AllResolvedIP []string `json:"allResolvedIps"`

	TLS struct {
		Version                 string   `json:"version"`
		CipherSuite             string   `json:"cipherSuite"`
		NegotiatedGroup         string   `json:"negotiatedGroup"`
		IsHybridMLKEM           bool     `json:"isHybridMlKem"`
		IsPureMLKEM             bool     `json:"isPureMlKem"`
		PureMLKEMSupported      bool     `json:"pureMlKemSupported"`
		PureMLKEMGroup          string   `json:"pureMlKemGroup,omitempty"`
		HybridFallbackObserved  bool     `json:"hybridFallbackObserved,omitempty"`
		HybridFailureKind       string   `json:"hybridFailureKind,omitempty"` // "transport_drop" | "tls_alert" | "handshake_error"
		HybridFailureError      string   `json:"hybridFailureError,omitempty"`
		PQCMiddleboxIntolerance bool     `json:"pqcMiddleboxIntolerance,omitempty"`
		PQCMiddleboxDetail      string   `json:"pqcMiddleboxDetail,omitempty"`
		ALPN                    string   `json:"alpn"`
		ChainVerifiedSystem     bool     `json:"chainVerifiedSystem"`
		VerifyError             string   `json:"verifyError,omitempty"`
		HandshakeMs             int64    `json:"handshakeMs"`
		ClassicalHandshakeMs    int64    `json:"classicalHandshakeMs,omitempty"`
		GroupsOffered           []string `json:"groupsOffered"`
	} `json:"tls"`

	Dimensions ScanDimensions `json:"dimensions"`

	HandshakeWire struct {
		PQC                   HandshakeTapMetrics  `json:"pqc"`
		Classical             *HandshakeTapMetrics `json:"classical,omitempty"`
		ClientHelloDeltaBytes *int                 `json:"clientHelloDeltaBytes,omitempty"`
		MTURiskLevel          string               `json:"mtuRiskLevel"` // "low" | "watch" | "elevated" | "unknown"
		Observation           string               `json:"observation"`
	} `json:"handshakeWire"`

	EdgeVsOrigin struct {
		HTTPProbeStatus         string   `json:"httpProbeStatus"` // "ok" | "failed" | "skipped"
		HTTPProbeError          string   `json:"httpProbeError,omitempty"`
		CDNDetected             string   `json:"cdnDetected,omitempty"`
		ServerHeader            string   `json:"serverHeader,omitempty"`
		EdgeSignals             []string `json:"edgeSignals"`
		HSTS                    string   `json:"hsts"`            // "enabled" | "not_set" | "unknown"
		HTTP3Advertised         string   `json:"http3Advertised"` // "advertised" | "not_detected" | "unknown"
		OriginVisibilityWarning bool     `json:"originVisibilityWarning"`
		Summary                 string   `json:"summary"`
	} `json:"edgeVsOrigin"`

	HTTP3Quic HTTP3QuicObservation `json:"http3Quic"`

	Chrome2027 Chrome2027Assessment `json:"chrome2027"`

	Limitations []string `json:"limitations"`
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS10:
		return "TLSv1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func curveInfo(c tls.CurveID) (name string, isHybridPQC bool, isPurePQC bool) {
	switch c {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768", true, false
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768", true, false
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024", true, false
	case tls.MLKEM1024:
		return "MLKEM1024", false, true
	case tls.X25519:
		return "X25519", false, false
	case tls.CurveP256:
		return "secp256r1 (P-256)", false, false
	case tls.CurveP384:
		return "secp384r1 (P-384)", false, false
	case tls.CurveP521:
		return "secp521r1 (P-521)", false, false
	case 0:
		return "None / RSA Key Exchange", false, false
	default:
		return fmt.Sprintf("CurveID(0x%04x)", uint16(c)), false, false
	}
}

func curveName(c tls.CurveID) (name string, isHybridPQC bool) {
	n, hyb, _ := curveInfo(c)
	return n, hyb
}

func isServerAuthEKUCert(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	// Matches ZLint util.IsServerAuthCert: a CA without an EKU extension is unrestricted for serverAuth.
	if len(cert.ExtKeyUsage) == 0 && len(cert.UnknownExtKeyUsage) == 0 {
		return true
	}
	for _, eku := range cert.ExtKeyUsage {
		if eku == x509.ExtKeyUsageServerAuth || eku == x509.ExtKeyUsageAny {
			return true
		}
	}
	return false
}

// IsChrome2027AffectedCACert evaluates a single X.509 certificate against Chrome's March 15, 2027
// ECDSA P-256 CA distrust rule (aligned with ZLint e_ca_ecdsa_p256_key_not_allowed):
// applies to CA certificates (IsCA=true) with an ECDSA P-256 public key that are valid for TLS serverAuth
// (including CAs with no EKU extension), regardless of issuance date. Excludes leaf certs and S/MIME-only CAs.
func IsChrome2027AffectedCACert(cert *x509.Certificate) bool {
	if cert == nil || !cert.IsCA || !isServerAuthEKUCert(cert) {
		return false
	}
	pk, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || pk == nil || pk.Curve == nil {
		return false
	}
	curveStr := pk.Curve.Params().Name
	return strings.EqualFold(curveStr, "P-256") || strings.EqualFold(curveStr, "prime256v1") || strings.EqualFold(curveStr, "secp256r1")
}

func inspectCertNode(cert *x509.Certificate, depth int) (CertAnalysis, bool) {
	pkAlg := cert.PublicKeyAlgorithm.String()
	keyDetail := pkAlg
	isP256Key := false

	switch pk := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		curveStr := pk.Curve.Params().Name
		keyDetail = fmt.Sprintf("ECDSA %s", curveStr)
		if strings.EqualFold(curveStr, "P-256") || strings.EqualFold(curveStr, "prime256v1") || strings.EqualFold(curveStr, "secp256r1") {
			isP256Key = true
		}
	case *rsa.PublicKey:
		keyDetail = fmt.Sprintf("RSA %d-bit", pk.N.BitLen())
	case ed25519.PublicKey:
		keyDetail = "Ed25519"
	case *mldsa.PublicKey:
		if pk != nil {
			keyDetail = pk.Parameters().String()
			pkAlg = keyDetail
		}
	default:
		keyDetail = pkAlg
	}

	role := "non_ca_extra"
	if depth == 0 {
		role = "leaf"
	} else if cert.IsCA {
		if cert.Subject.String() == cert.Issuer.String() {
			role = "root_ca"
		} else {
			role = "intermediate_ca"
		}
	}

	isLeafP256 := depth == 0 && isP256Key
	// Chrome's March 15, 2027 distrust specifically targets serverAuth-capable CA keys (IsCA == true), not leaf or S/MIME-only keys.
	isAffectedCA := depth >= 1 && IsChrome2027AffectedCACert(cert)

	return CertAnalysis{
		Depth:               depth,
		Role:                role,
		Subject:             cert.Subject.String(),
		Issuer:              cert.Issuer.String(),
		IsCA:                cert.IsCA,
		PublicKeyAlgorithm:  pkAlg,
		KeyDetail:           keyDetail,
		SignatureAlgorithm:  cert.SignatureAlgorithm.String(),
		NotBefore:           cert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:            cert.NotAfter.UTC().Format(time.RFC3339),
		IsLeafP256:          isLeafP256,
		IsAffectedP256CAKey: isAffectedCA,
	}, isAffectedCA
}

// AnalyzeDERChain inspects raw served peer certificates (legacy helper kept for unit tests).
func AnalyzeDERChain(certs []*x509.Certificate) Chrome2027Assessment {
	return AnalyzeChrome2027("", certs, time.Now())
}

// AnalyzeChrome2027 builds real VerifiedChains against the embedded Chrome Root Store snapshot
// (handling root anchors and cross-signed alternative paths) and evaluates Chrome's planned
// March 15, 2027 ECDSA P-256 CA distrust policy.
func AnalyzeChrome2027(host string, certs []*x509.Certificate, now time.Time) Chrome2027Assessment {
	return AnalyzeChrome2027WithSCTs(host, certs, nil, now)
}

// AnalyzeChrome2027WithSCTs evaluates VerifiedChains against Chrome Root Store ConstraintSets
// (using embedded X.509 precertificate SCTs and optional TLS handshake SCTs) at Chrome 164.
func AnalyzeChrome2027WithSCTs(host string, certs []*x509.Certificate, tlsSCTs [][]byte, now time.Time) Chrome2027Assessment {
	chromePool, rootCount := chromeroots.Pool()
	return analyzeChrome2027WithRoots(host, certs, tlsSCTs, chromePool, rootCount, chromeroots.StoreVersion, chromeroots.StoreSnapshotDate, now)
}

var chrome2027EnforcementDate = time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)

func analyzeChrome2027WithRoots(host string, certs []*x509.Certificate, tlsSCTs [][]byte, chromePool *x509.CertPool, rootCount int, storeVersion, storeDate string, now time.Time) Chrome2027Assessment {
	ctMeta := chromeroots.CTLogMeta()
	out := Chrome2027Assessment{
		Status:                 "unknown",
		StatusLabel:            "Unable to Determine",
		EvaluatedChromeVersion: chromeroots.TargetChromeVersion27,
		ChromeRootStoreVersion: storeVersion,
		ChromeRootStoreDate:    storeDate,
		ChromeRootCount:        rootCount,
		AffectedCAs:            []string{},
		VerifiedPaths:          []VerifiedPathAnalysis{},
		ServedChain:            make([]CertAnalysis, 0, len(certs)),
		Caveat:                 fmt.Sprintf("Evaluated for Chrome %s against embedded %s (%d roots, %s) + Chrome CT Log List v%s (%d logs, %s). Evaluates X.509/TLS RFC 6962 SCTs against root ConstraintSets only; does NOT replicate full Chrome CT Policy (multi-operator diversity), OCSP stapled SCTs, revocation, AIA fetching, or platform overrides.", chromeroots.TargetChromeVersion27, storeVersion, rootCount, storeDate, ctMeta.Version, ctMeta.LogCount, ctMeta.LogListTimestamp),
	}

	if len(certs) == 0 {
		out.Summary = "No peer certificates were observed during the handshake."
		return out
	}

	if certs[0].NotAfter.Before(chrome2027EnforcementDate) {
		out.LeafExpiresBeforeEnforcement = true
		out.LeafEnforcementNote = fmt.Sprintf("Observed leaf certificate expires %s (before Chrome's March 15, 2027 enforcement date); this result reflects the currently served issuer chain, not a future renewed certificate.", certs[0].NotAfter.UTC().Format("2006-01-02"))
	}

	seenAffected := make(map[string]bool)
	addAffected := func(subj string) {
		if subj != "" && !seenAffected[subj] {
			seenAffected[subj] = true
			out.AffectedCAs = append(out.AffectedCAs, subj)
		}
	}

	servedHasP256CA := false
	for i, cert := range certs {
		node, isAff := inspectCertNode(cert, i)
		if i == 0 {
			out.LeafIsP256 = node.IsLeafP256
			out.LeafKeyDetail = node.KeyDetail
			out.LeafSignatureAlgorithm = node.SignatureAlgorithm
		}
		if isAff {
			servedHasP256CA = true
			addAffected(node.Subject)
		}
		out.ServedChain = append(out.ServedChain, node)
	}

	// Build real VerifiedChains against the embedded Chrome Root Store (including alternate cross-signed paths)
	intermediates := x509.NewCertPool()
	for _, ic := range certs[1:] {
		intermediates.AddCert(ic)
	}
	verifyOpts := x509.VerifyOptions{
		DNSName:       host,
		Roots:         chromePool,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	verifiedChains, vErr := certs[0].Verify(verifyOpts)
	if vErr != nil || len(verifiedChains) == 0 {
		if vErr != nil {
			out.ChromeVerifyError = vErr.Error()
		}
		if servedHasP256CA {
			out.Status = "observed_p256_ca"
			out.StatusLabel = "P-256 CA Observed (Unverified in Chrome Root Store)"
			out.Summary = fmt.Sprintf("Observed %d ECDSA P-256 CA certificate(s) in the served chain (%s), though a complete Chrome Root Store trust path could not be verified (%s).", len(out.AffectedCAs), strings.Join(out.AffectedCAs, "; "), out.ChromeVerifyError)
		} else {
			out.Status = "unknown"
			out.StatusLabel = "Unknown — Chrome Trust Path Not Verified"
			out.Summary = fmt.Sprintf("Could not construct a verified trust path against %s (%s). Incomplete intermediate chains or private/untrusted roots cannot be marked safe for Chrome 2027.", chromeroots.StoreVersion, out.ChromeVerifyError)
		}
		return out
	}

	// Inspect every Chrome-verified trust path (leaf -> intermediates -> matched Chrome root anchor)
	out.VerifiedPathCount = len(verifiedChains)
	for idx, chain := range verifiedChains {
		path := VerifiedPathAnalysis{
			ChainIndex:  idx + 1,
			AffectedCAs: []string{},
			Certs:       make([]CertAnalysis, 0, len(chain)),
		}
		var rootCert *x509.Certificate
		for depth, cert := range chain {
			node, isAff := inspectCertNode(cert, depth)
			if depth == len(chain)-1 && cert.IsCA {
				node.Role = "root_ca"
				path.RootSubject = node.Subject
				path.RootKeyDetail = node.KeyDetail
				rootCert = cert
			}
			if isAff {
				path.HasAffectedP256CA = true
				path.AffectedCAs = append(path.AffectedCAs, node.Subject)
				addAffected(node.Subject)
			}
			path.Certs = append(path.Certs, node)
		}
		// Verify RFC 6962 embedded & TLS SCTs against THIS verified path's exact issuer (chain[1])
		sctSum, eligibleTsMs := chromeroots.VerifyChainSCTs(chain, tlsSCTs, now)
		path.SCTVerification = &sctSum

		// Evaluate full Chrome Root Store ConstraintSets independently of P-256 exposure (Codex P1-1..P1-4)
		constraintStatus := "satisfied"
		if rootCert != nil {
			if rc, hasC := chromeroots.ConstraintForCert(rootCert); hasC {
				path.HasChromeConstraints = true
				evalRes := chromeroots.EvaluateRootConstraint(rc, chromeroots.TargetChromeVersion27, eligibleTsMs, false, sctSum.SnapshotStale)
				path.ConstraintEvaluation = &evalRes
				constraintStatus = evalRes.Status
				if evalRes.ActiveSctNotAfterSec > 0 {
					cutoff := time.Unix(evalRes.ActiveSctNotAfterSec, 0).UTC().Format("2006-01-02")
					switch evalRes.Status {
					case "satisfied":
						path.ChromeConstraintNote = fmt.Sprintf("Root anchor SCT cutoff %s satisfied for Chrome %s via %d cryptographically verified RFC 6962 SCT(s) (%d distinct operator(s); separate from full Chrome CT Policy).", cutoff, chromeroots.TargetChromeVersion27, sctSum.ConstraintEligibleCnt, len(sctSum.DistinctOperators))
					case "unsatisfied":
						path.ChromeConstraintNote = fmt.Sprintf("Root anchor SCT cutoff %s unsatisfied for Chrome %s.", cutoff, chromeroots.TargetChromeVersion27)
					default:
						path.ChromeConstraintNote = fmt.Sprintf("Root anchor carries Chrome %s SCT cutoff %s (%s).", chromeroots.TargetChromeVersion27, cutoff, evalRes.Reason)
					}
				} else {
					path.ChromeConstraintNote = evalRes.Reason
				}
			}
		}

		// Aggregate path outcomes with independent constraint vs P-256 handling
		switch {
		case path.HasAffectedP256CA:
			out.AffectedPathCount++
		case constraintStatus == "satisfied":
			out.SafePathCount++
		default:
			out.ConstrainedPathCount++
		}
		out.VerifiedPaths = append(out.VerifiedPaths, path)
	}

	switch {
	case out.AffectedPathCount == out.VerifiedPathCount:
		out.Status = "affected_all_paths"
		out.StatusLabel = "Affected — All Chrome Trust Paths Use ECDSA P-256 CA"
		out.Summary = fmt.Sprintf("Verified %d trust path(s) against %s and ALL %d rely on an ECDSA P-256 CA (%s). Chrome 164+ plans to distrust ECDSA P-256 CA keys starting March 15, 2027 (hard-blocking HSTS sites). Rotate to a P-384 or RSA 3072+ CA chain before the deadline.", out.VerifiedPathCount, storeVersion, out.AffectedPathCount, strings.Join(out.AffectedCAs, "; "))
	case out.AffectedPathCount > 0:
		out.Status = "affected_partial_paths"
		out.StatusLabel = "Partially Affected — Alternate Chrome Path Exists"
		out.Summary = fmt.Sprintf("Verified %d Chrome trust path(s): %d path(s) contain an ECDSA P-256 CA (%s), while %d non-P-256 path(s) satisfied root constraints and %d remained constrained/unknown. Update your served intermediate chain so Chrome never depends on the P-256 CA path.", out.VerifiedPathCount, out.AffectedPathCount, strings.Join(out.AffectedCAs, "; "), out.SafePathCount, out.ConstrainedPathCount)
	case out.SafePathCount == 0 && out.ConstrainedPathCount > 0:
		out.Status = "constrained_verified"
		out.StatusLabel = "Indeterminate — Root Anchor Constraint Unresolved"
		out.Summary = fmt.Sprintf("Zero ECDSA P-256 CA keys were found in %d verified path(s), but matched root anchor constraint(s) in %s could not be definitively resolved from observed X.509/TLS SCTs.", out.ConstrainedPathCount, storeVersion)
	case out.SafePathCount > 0 && out.ConstrainedPathCount > 0:
		out.Status = "constrained_verified"
		out.StatusLabel = "Partially Resolved — Safe Path Exists Alongside Unresolved Constrained Path"
		out.Summary = fmt.Sprintf("Zero ECDSA P-256 CA keys were found across %d verified path(s): %d path(s) satisfied root ConstraintSets for Chrome %s, while %d additional path(s) carry unresolved anchor constraints (cannot assert every Chrome path is resolved).", out.VerifiedPathCount, out.SafePathCount, chromeroots.TargetChromeVersion27, out.ConstrainedPathCount)
	default:
		out.Status = "not_affected_verified"
		out.StatusLabel = "Not Affected — Verified Against Chrome Root Store"
		out.Summary = fmt.Sprintf("Verified all %d trust path(s) against %s (%d roots) for Chrome %s with zero ECDSA P-256 CA keys and satisfied root ConstraintSets (note: does not replace full Chrome CT Policy or revocation checks).", out.SafePathCount, storeVersion, rootCount, chromeroots.TargetChromeVersion27)
	}

	return out
}

// isTLSGroupRejectionError returns true only when the server responded with an explicit TLS group/handshake
// negotiation alert (handshake_failure 40, illegal_parameter 47, protocol_version 70, insufficient_security 71,
// missing_extension 109) rather than a timeout, bare TCP EOF, or unrelated TLS alert (Codex P2-1 / P2-3).
func isTLSGroupRejectionError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return false
	}
	var alertErr tls.AlertError
	if errors.As(err, &alertErr) {
		switch uint8(alertErr) {
		case 40, 47, 70, 71, 109: // handshake_failure, illegal_parameter, protocol_version, insufficient_security, missing_extension
			return true
		default:
			return false
		}
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "handshake failure") ||
		strings.Contains(low, "illegal parameter") ||
		strings.Contains(low, "protocol version") ||
		strings.Contains(low, "insufficient security") ||
		strings.Contains(low, "no mutually supported")
}

func dialPinnedTLS(ctx context.Context, pinnedIP netip.Addr, host string, port int, protoKind string, curves []tls.CurveID) (tls.ConnectionState, HandshakeTapMetrics, int64, bool, string, error) {
	addr := net.JoinHostPort(pinnedIP.String(), fmt.Sprintf("%d", port))
	dialer := &net.Dialer{Timeout: 4 * time.Second}

	start := time.Now()
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, HandshakeTapMetrics{}, 0, false, "", fmt.Errorf("TCP connect to pinned IP %s failed", addr)
	}
	defer rawConn.Close()

	_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))
	tap := newTLSTapConn(rawConn)

	alpn := []string{}
	if protoKind == "https" {
		alpn = []string{"h2", "http/1.1"}
	}

	// Perform handshake with InsecureSkipVerify=true so we can always capture the real negotiated group & DER chain,
	// then run explicit x509.Verify with DNSName=host against the system root pool to report honest verification status.
	tlsCfg := &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
		CurvePreferences:   curves,
		NextProtos:         alpn,
		InsecureSkipVerify: true,
	}

	tlsConn := tls.Client(tap, tlsCfg)
	if hsErr := tlsConn.HandshakeContext(ctx); hsErr != nil {
		metrics := tap.StopCapture()
		return tls.ConnectionState{}, metrics, time.Since(start).Milliseconds(), false, "", fmt.Errorf("TLS handshake failed: %w", hsErr)
	}

	durationMs := time.Since(start).Milliseconds()
	state := tlsConn.ConnectionState()
	metrics := tap.StopCapture()

	// Explicit standard X.509 verification against host + system roots
	verified := false
	verifyErrMsg := ""
	if len(state.PeerCertificates) > 0 {
		intermediates := x509.NewCertPool()
		for _, ic := range state.PeerCertificates[1:] {
			intermediates.AddCert(ic)
		}
		_, vErr := state.PeerCertificates[0].Verify(x509.VerifyOptions{
			DNSName:       host,
			Intermediates: intermediates,
			CurrentTime:   time.Now(),
		})
		if vErr == nil {
			verified = true
		} else {
			verifyErrMsg = vErr.Error()
		}
	}

	return state, metrics, durationMs, verified, verifyErrMsg, nil
}

func probePinnedHTTPHeaders(ctx context.Context, pinnedIP netip.Addr, host string, port int) (ok bool, errMsg string, cdn string, serverHeader string, signals []string, hsts bool, h3 bool) {
	signals = []string{}
	addr := net.JoinHostPort(pinnedIP.String(), fmt.Sprintf("%d", port))

	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
			d := &net.Dialer{Timeout: 3 * time.Second}
			return d.DialContext(dctx, "tcp", addr)
		},
		TLSClientConfig: &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   4 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	targetURL := fmt.Sprintf("https://%s/", host)
	if port != 443 {
		targetURL = fmt.Sprintf("https://%s:%d/", host, port)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, targetURL, nil)
	if err != nil {
		return false, err.Error(), "", "", signals, false, false
	}
	req.Host = host
	req.Header.Set("User-Agent", "UpdateTLS-GoProbe/1.0 (+https://updatetls.dev)")

	resp, err := client.Do(req)
	if err != nil {
		return false, err.Error(), "", "", signals, false, false
	}
	defer resp.Body.Close()

	serverHeader = resp.Header.Get("Server")
	cfRay := resp.Header.Get("CF-Ray")
	amzCf := resp.Header.Get("X-Amz-Cf-Id")
	fastly := resp.Header.Get("X-Served-By")
	vercel := resp.Header.Get("X-Vercel-Id")
	akamai := resp.Header.Get("X-Akamai-Transformed")
	via := resp.Header.Get("Via")
	altSvc := resp.Header.Get("Alt-Svc")
	hsts = resp.Header.Get("Strict-Transport-Security") != ""
	h3 = strings.Contains(altSvc, "h3=") || strings.Contains(altSvc, "h3-29=")

	lowerSrv := strings.ToLower(serverHeader)
	switch {
	case cfRay != "" || strings.Contains(lowerSrv, "cloudflare"):
		cdn = "Cloudflare Edge"
		if cfRay != "" {
			signals = append(signals, "cf-ray: "+cfRay)
		}
	case amzCf != "" || strings.Contains(strings.ToLower(via), "cloudfront"):
		cdn = "AWS CloudFront"
		signals = append(signals, "x-amz-cf-id present")
	case strings.Contains(strings.ToLower(fastly), "cache-") || strings.Contains(lowerSrv, "fastly"):
		cdn = "Fastly CDN"
		if fastly != "" {
			signals = append(signals, "x-served-by: "+fastly)
		}
	case vercel != "" || strings.Contains(lowerSrv, "vercel"):
		cdn = "Vercel Edge Network"
		if vercel != "" {
			signals = append(signals, "x-vercel-id present")
		}
	case akamai != "":
		cdn = "Akamai Edge"
		signals = append(signals, "akamai header present")
	case lowerSrv == "gws" || lowerSrv == "sffe" || lowerSrv == "esf":
		cdn = "Google Front End (GFE)"
	}

	if serverHeader != "" {
		signals = append(signals, "server: "+serverHeader)
	}
	if h3 {
		signals = append(signals, "alt-svc: HTTP/3 (h3)")
	}
	return true, "", cdn, serverHeader, signals, hsts, h3
}

// classifyHybridHandshakeFailure distinguishes transport-level drops (EOF/reset/timeout)
// from explicit TLS negotiation alerts so we never assert a middlebox cause on a TLS alert (Codex P2-4).
func classifyHybridHandshakeFailure(err error, wireMetrics HandshakeTapMetrics) (kind string, allowClassicalFallback bool) {
	if err == nil {
		return "", false
	}
	if isTLSGroupRejectionError(err) {
		return "tls_alert", true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return "transport_drop", true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "transport_drop", true
	}
	if wireMetrics.ClientHelloRecordBytes > 0 {
		return "handshake_error", true
	}
	return "", false
}

// ScanPublicHost executes a single-resolution pinned-IP TLS 1.3 PQC + classical baseline observation.
func ScanPublicHost(ctx context.Context, rawHost string) (*ScanObservation, error) {
	host, port, protoKind, err := SanitizePublicTarget(rawHost)
	if err != nil {
		return nil, err
	}

	pinnedIP, allResolved, err := ResolveAndPin(ctx, host)
	if err != nil {
		return nil, err
	}

	return scanPinnedPublicHost(ctx, host, port, protoKind, pinnedIP, allResolved)
}

func scanPinnedPublicHost(ctx context.Context, host string, port int, protoKind string, pinnedIP netip.Addr, allResolved []string) (*ScanObservation, error) {
	pqcCurves := []tls.CurveID{
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.SecP384r1MLKEM1024,
		tls.X25519,
		tls.CurveP256,
	}
	classicalCurves := []tls.CurveID{
		tls.X25519,
		tls.CurveP256,
	}

	pqcState, pqcWire, pqcMs, verified, verifyErr, pqcErr := dialPinnedTLS(ctx, pinnedIP, host, port, protoKind, pqcCurves)
	hybridFallback := false
	hybridFailKind := ""
	hybridFailErr := ""
	fallbackDetail := ""
	var fallbackClsState tls.ConnectionState
	var fallbackClsWire HandshakeTapMetrics
	var fallbackClsMs int64

	if pqcErr != nil {
		kind, shouldFallback := classifyHybridHandshakeFailure(pqcErr, pqcWire)
		if !shouldFallback {
			return nil, pqcErr
		}
		clsState, clsWire, clsMs, clsVerified, clsVerifyErr, clsErr := dialPinnedTLS(ctx, pinnedIP, host, port, protoKind, classicalCurves)
		if clsErr != nil {
			return nil, pqcErr
		}
		hybridFallback = true
		hybridFailKind = kind
		hybridFailErr = pqcErr.Error()
		pqcState = clsState
		pqcMs = clsMs
		verified = clsVerified
		verifyErr = clsVerifyErr
		fallbackClsState = clsState
		fallbackClsWire = clsWire
		fallbackClsMs = clsMs
		if kind == "transport_drop" {
			fallbackDetail = fmt.Sprintf(
				"Hybrid ML-KEM ClientHello (%d bytes) encountered a transport drop (%v), whereas a classical ClientHello (%d bytes) succeeded on %s. Inconclusive from one probe: may reflect middlebox/DPI ClientHello fragmentation intolerance or a transient network/server reset.",
				pqcWire.ClientHelloRecordBytes, pqcErr, clsWire.ClientHelloRecordBytes, pinnedIP.String(),
			)
		} else {
			fallbackDetail = fmt.Sprintf(
				"Hybrid ML-KEM ClientHello (%d bytes) failed with %s (%v), while a classical ClientHello (%d bytes) succeeded on %s. Outcome is inconclusive without multi-attempt packet capture.",
				pqcWire.ClientHelloRecordBytes, kind, pqcErr, clsWire.ClientHelloRecordBytes, pinnedIP.String(),
			)
		}
	}

	offeredNames := make([]string, 0, len(pqcCurves))
	for _, c := range pqcCurves {
		name, _ := curveName(c)
		offeredNames = append(offeredNames, name)
	}

	obs := &ScanObservation{
		Schema:        ScanSchemaVersion,
		RulesVersion:  RulesVersion,
		ProbeEngine:   fmt.Sprintf("UpdateTLS Unified Engine (%s)", runtime.Version()),
		ClientProfile: fmt.Sprintf("TLS 1.3 Hybrid PQC (%s)", strings.Join(offeredNames, ", ")),
		ScannedAt:     time.Now().UTC().Format(time.RFC3339),
		Host:          host,
		Port:          port,
		ProtocolKind:  protoKind,
		PinnedIP:      pinnedIP.String(),
		AllResolvedIP: allResolved,
	}

	grpName, isHybrid, isPure := curveInfo(pqcState.CurveID)
	obs.TLS.Version = tlsVersionName(pqcState.Version)
	obs.TLS.CipherSuite = tls.CipherSuiteName(pqcState.CipherSuite)
	obs.TLS.NegotiatedGroup = grpName
	obs.TLS.IsHybridMLKEM = !hybridFallback && isHybrid
	obs.TLS.IsPureMLKEM = !hybridFallback && isPure
	obs.TLS.HybridFallbackObserved = hybridFallback
	obs.TLS.HybridFailureKind = hybridFailKind
	obs.TLS.HybridFailureError = hybridFailErr
	// Only flag possible middlebox intolerance on transport drops (never on explicit TLS alerts).
	obs.TLS.PQCMiddleboxIntolerance = hybridFallback && hybridFailKind == "transport_drop"
	obs.TLS.PQCMiddleboxDetail = fallbackDetail
	obs.TLS.ALPN = pqcState.NegotiatedProtocol
	obs.TLS.ChainVerifiedSystem = verified
	obs.TLS.VerifyError = verifyErr
	obs.TLS.HandshakeMs = pqcMs
	obs.TLS.GroupsOffered = offeredNames

	// Dimension 1 & 2: Default KEX + Hybrid PQC
	obs.Dimensions.DefaultKex.Group = grpName
	switch {
	case obs.TLS.IsHybridMLKEM:
		obs.Dimensions.DefaultKex.Tier = "hybrid_pqc"
		obs.Dimensions.HybridPQC.Supported = true
		obs.Dimensions.HybridPQC.Group = grpName
	case obs.TLS.IsPureMLKEM:
		obs.Dimensions.DefaultKex.Tier = "pure_pqc"
	default:
		obs.Dimensions.DefaultKex.Tier = "classical"
	}

	// Probe 2: Classical comparison against the SAME pinned IP (reuse fallback result if already executed)
	var classicalNote string
	if hybridFallback {
		clsGrp, _, _ := curveInfo(fallbackClsState.CurveID)
		obs.TLS.ClassicalHandshakeMs = fallbackClsMs
		obs.HandshakeWire.Classical = &fallbackClsWire
		obs.Dimensions.ClassicalFallback.Supported = true
		obs.Dimensions.ClassicalFallback.Group = clsGrp
		obs.Dimensions.ClassicalFallback.Detail = fmt.Sprintf("Classical fallback succeeded with %s (%s) in %dms after hybrid ML-KEM attempt failed (%s)", clsGrp, tlsVersionName(fallbackClsState.Version), fallbackClsMs, hybridFailKind)
		if pqcWire.ClientHelloRecordBytes > 0 && fallbackClsWire.ClientHelloRecordBytes > 0 {
			delta := pqcWire.ClientHelloRecordBytes - fallbackClsWire.ClientHelloRecordBytes
			obs.HandshakeWire.ClientHelloDeltaBytes = &delta
		}
		classicalNote = fallbackDetail
	} else if clsState, clsWire, clsMs, _, _, clsErr := dialPinnedTLS(ctx, pinnedIP, host, port, protoKind, classicalCurves); clsErr == nil {
		clsGrp, _, _ := curveInfo(clsState.CurveID)
		obs.TLS.ClassicalHandshakeMs = clsMs
		obs.HandshakeWire.Classical = &clsWire
		obs.Dimensions.ClassicalFallback.Supported = true
		obs.Dimensions.ClassicalFallback.Group = clsGrp
		obs.Dimensions.ClassicalFallback.Detail = fmt.Sprintf("Classical client negotiated %s (%s) in %dms", clsGrp, tlsVersionName(clsState.Version), clsMs)
		if pqcWire.ClientHelloRecordBytes > 0 && clsWire.ClientHelloRecordBytes > 0 {
			delta := pqcWire.ClientHelloRecordBytes - clsWire.ClientHelloRecordBytes
			obs.HandshakeWire.ClientHelloDeltaBytes = &delta
		}
	} else {
		obs.Dimensions.ClassicalFallback.Supported = false
		obs.Dimensions.ClassicalFallback.Detail = fmt.Sprintf("Classical baseline handshake did not complete (%v)", clsErr)
		classicalNote = fmt.Sprintf("Classical comparison handshake was not completed (%v); ClientHello delta bytes omitted.", clsErr)
	}

	// Probe 3: Independent Pure-PQ MLKEM1024 (Go 1.27 CurveID=514) bounded check against the SAME pinned IP
	// Always execute independently (even if hybrid fallback occurred — Codex P2-4).
	pureCtx, pureCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	pureState, _, pureMs, _, _, pureErr := dialPinnedTLS(pureCtx, pinnedIP, host, port, protoKind, []tls.CurveID{tls.MLKEM1024})
	pureCancel()
	if pureErr == nil {
		pureGrp, _, negotiatedPure := curveInfo(pureState.CurveID)
		if negotiatedPure {
			obs.TLS.PureMLKEMSupported = true
			obs.TLS.PureMLKEMGroup = pureGrp
			obs.Dimensions.PurePQC.Status = "supported"
			obs.Dimensions.PurePQC.Group = pureGrp
			obs.Dimensions.PurePQC.Detail = fmt.Sprintf("Negotiated pure post-quantum %s (%s) in %dms", pureGrp, tlsVersionName(pureState.Version), pureMs)
		} else {
			obs.Dimensions.PurePQC.Status = "not_supported"
			obs.Dimensions.PurePQC.Detail = fmt.Sprintf("Server declined MLKEM1024 and negotiated %s instead", pureGrp)
		}
	} else if isTLSGroupRejectionError(pureErr) {
		obs.Dimensions.PurePQC.Status = "not_supported"
		obs.Dimensions.PurePQC.Detail = fmt.Sprintf("Server rejected pure-PQ MLKEM1024-only ClientHello (%v)", pureErr)
	} else {
		obs.Dimensions.PurePQC.Status = "probe_failed"
		obs.Dimensions.PurePQC.Detail = fmt.Sprintf("MLKEM1024 probe was inconclusive due to network/timeout error (%v)", pureErr)
	}

	obs.HandshakeWire.PQC = pqcWire

	// Honest wire-level ClientHello & HRR observation (no guessing)
	switch {
	case hybridFallback && hybridFailKind == "transport_drop":
		obs.HandshakeWire.MTURiskLevel = "elevated"
		obs.HandshakeWire.Observation = fallbackDetail
	case hybridFallback:
		obs.HandshakeWire.MTURiskLevel = "watch"
		obs.HandshakeWire.Observation = fallbackDetail
	case pqcWire.ParseIncomplete || pqcWire.ClientHelloRecordBytes == 0:
		obs.HandshakeWire.MTURiskLevel = "unknown"
		obs.HandshakeWire.Observation = "Exact ClientHello/ServerHello wire frames could not be completely parsed."
	case pqcWire.HelloRetryObserved:
		obs.HandshakeWire.MTURiskLevel = "watch"
		obs.HandshakeWire.Observation = fmt.Sprintf("Observed a real TLS 1.3 HelloRetryRequest (HRR) frame on the wire (initial ClientHello record: %d bytes; total ClientHello flights: %d). Supporting X25519MLKEM768 avoids this extra handshake round-trip for modern browsers.", pqcWire.ClientHelloRecordBytes, pqcWire.ClientHelloCount)
	case pqcWire.ClientHelloRecordBytes > 1460:
		obs.HandshakeWire.MTURiskLevel = "elevated"
		obs.HandshakeWire.Observation = fmt.Sprintf("Initial ClientHello TLS record measured %d bytes (above typical 1,460B TCP MSS on 1,500B Ethernet MTU). Actual TCP fragmentation depends on path MTU; keep classical fallback enabled for strict corporate middleboxes.", pqcWire.ClientHelloRecordBytes)
	case pqcWire.ClientHelloRecordBytes > 1200:
		obs.HandshakeWire.MTURiskLevel = "watch"
		obs.HandshakeWire.Observation = fmt.Sprintf("Initial ClientHello TLS record measured %d bytes — near common PPPoE/VPN MTU limits.", pqcWire.ClientHelloRecordBytes)
	default:
		obs.HandshakeWire.MTURiskLevel = "low"
		obs.HandshakeWire.Observation = fmt.Sprintf("Initial ClientHello TLS record measured %d bytes (fits inside a single typical 1,460B TCP segment).", pqcWire.ClientHelloRecordBytes)
	}

	// HTTPS-only Edge/CDN header inspection (pinned IP, no redirects, explicit tri-state reporting)
	obs.EdgeVsOrigin.EdgeSignals = []string{}
	obs.EdgeVsOrigin.HSTS = "unknown"
	obs.EdgeVsOrigin.HTTP3Advertised = "unknown"
	if protoKind == "https" {
		httpOk, httpErr, cdn, srv, sigs, hsts, h3 := probePinnedHTTPHeaders(ctx, pinnedIP, host, port)
		if !httpOk {
			obs.EdgeVsOrigin.HTTPProbeStatus = "failed"
			obs.EdgeVsOrigin.HTTPProbeError = httpErr
			obs.EdgeVsOrigin.Summary = fmt.Sprintf("HTTP HEAD header inspection failed on %s (%s). CDN presence, HSTS, and HTTP/3 status are unknown.", pinnedIP.String(), httpErr)
		} else {
			obs.EdgeVsOrigin.HTTPProbeStatus = "ok"
			obs.EdgeVsOrigin.CDNDetected = cdn
			obs.EdgeVsOrigin.ServerHeader = srv
			obs.EdgeVsOrigin.EdgeSignals = sigs
			if hsts {
				obs.EdgeVsOrigin.HSTS = "enabled"
			} else {
				obs.EdgeVsOrigin.HSTS = "not_set"
			}
			if h3 {
				obs.EdgeVsOrigin.HTTP3Advertised = "advertised"
			} else {
				obs.EdgeVsOrigin.HTTP3Advertised = "not_detected"
			}
			obs.EdgeVsOrigin.OriginVisibilityWarning = cdn != ""
			if cdn != "" {
				obs.EdgeVsOrigin.Summary = fmt.Sprintf("Detected %s terminating the public TLS connection on %s. External probes cannot verify whether the %s → Origin leg negotiates ML-KEM; run the offline Go probe directly on the origin server.", cdn, pinnedIP.String(), cdn)
			} else {
				obs.EdgeVsOrigin.Summary = fmt.Sprintf("No known CDN signature header was observed on %s. Absence of a CDN header does not prove direct origin termination (reverse proxies may strip headers).", pinnedIP.String())
			}
		}
	} else {
		obs.EdgeVsOrigin.HTTPProbeStatus = "skipped"
		obs.EdgeVsOrigin.Summary = fmt.Sprintf("Non-HTTPS TLS port (%d / %s): HTTP/HSTS/CDN edge checks are skipped.", port, protoKind)
	}

	// Real UDP HTTP/3 QUIC PQC handshake (HTTPS ports only, pinned IP, 2.8s budget)
	if protoKind == "https" {
		obs.HTTP3Quic = ProbePinnedHTTP3Quic(ctx, pinnedIP, host, port, pqcCurves)
	} else {
		obs.HTTP3Quic = HTTP3QuicObservation{
			Status:  "skipped",
			Summary: fmt.Sprintf("Non-HTTPS port (%d / %s): UDP HTTP/3 QUIC probe skipped.", port, protoKind),
		}
	}

	// Chrome 2027 VerifiedChains + RFC 6962 SCT ConstraintSet Analysis against embedded Chrome Root Store snapshot
	obs.Chrome2027 = AnalyzeChrome2027WithSCTs(host, pqcState.PeerCertificates, pqcState.SignedCertificateTimestamps, time.Now())

	// Dimension 5: Certificate authentication & Chrome 2027 trust path status
	obs.Dimensions.Authentication.LeafKeyDetail = obs.Chrome2027.LeafKeyDetail
	obs.Dimensions.Authentication.LeafSigAlg = obs.Chrome2027.LeafSignatureAlgorithm
	obs.Dimensions.Authentication.Chrome2027Status = obs.Chrome2027.Status
	upperKey := strings.ToUpper(obs.Chrome2027.LeafKeyDetail + " " + obs.Chrome2027.LeafSignatureAlgorithm)
	switch {
	case strings.Contains(upperKey, "ML-DSA") || strings.Contains(upperKey, "MLDSA"):
		obs.Dimensions.Authentication.Type = "mldsa_x509"
	case obs.Chrome2027.LeafKeyDetail != "":
		obs.Dimensions.Authentication.Type = "classical_x509"
	default:
		obs.Dimensions.Authentication.Type = "unknown"
	}

	obs.Limitations = []string{
		fmt.Sprintf("Observation reflects a single client profile connecting to pinned IP %s at %s.", pinnedIP.String(), obs.ScannedAt),
		"Other DNS A/AAAA records, Geo-routed CDN PoPs, or different client cipher/group lists may negotiate differently.",
		"Classical X.509 authentication does not make a site unsafe today; hybrid ML-KEM protects session confidentiality against Harvest-Now-Decrypt-Later.",
	}
	if classicalNote != "" {
		obs.Limitations = append(obs.Limitations, classicalNote)
	}

	return obs, nil
}
