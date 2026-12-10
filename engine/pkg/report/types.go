package report

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

const AuditSchemaVersion = "updatetls.audit.v1"

// HostAssetIdentity provides a stable, privacy-preserving host/asset identity across reboots and redactions
// so Before/After Diff never confuses two different redacted hosts ([REDACTED-HOST]).
type HostAssetIdentity struct {
	AssetID        string `json:"assetId"`        // Stable ID: "host-<16hex>" or "container-<16hex>"
	IdentitySource string `json:"identitySource"` // "machine-id-hmac" | "machine-id-hash" | "hostname-hmac" | "hostname-hash"
	Redacted       bool   `json:"redacted"`
	ScanID         string `json:"scanId"` // Unique per-run UUID v4
}

// FindingAsset identifies the logical software/endpoint asset independently of transient OS PIDs.
type FindingAsset struct {
	Type      string `json:"type"` // "process" | "package" | "binary" | "config" | "endpoint" | "system_policy" | "container"
	Product   string `json:"product"`
	Runtime   string `json:"runtime,omitempty"`
	ServiceID string `json:"serviceId,omitempty"`
}

// FindingCapability separates whether an asset has algorithmic PQC capability from whether it is enabled or verified.
type FindingCapability struct {
	Status     string   `json:"status"` // "supported" | "inferred" | "unsupported" | "unknown"
	Scope      string   `json:"scope"`  // "toolchain" | "library" | "package" | "config" | "protocol" | "runtime"
	Algorithms []string `json:"algorithms,omitempty"`
}

// FindingActivation captures whether PQC is actually configured/enabled/advertised at runtime.
type FindingActivation struct {
	Status string `json:"status"` // "enabled" | "advertised" | "disabled" | "unknown" | "not_applicable"
}

// FindingEvidence describes the provenance and confidence of the observation itself (not overall PQC compliance).
type FindingEvidence struct {
	Type       string `json:"type"`       // "live_negotiation" | "protocol_advertisement" | "static_config" | "build_metadata" | "package_db" | "runtime_maps" | "cli_probe" | "not_inspected"
	Confidence string `json:"confidence"` // "high" | "medium" | "low"
}

// FindingVerification separates live protocol verification from static/inferred claims.
type FindingVerification struct {
	Status string `json:"status"` // "negotiated" | "advertised_only" | "not_tested" | "failed"
}

// FindingEvidenceModel is the additive structured evidence representation (v2.6+) decoupling
// capability, activation, evidence provenance, protocol verification, and policy compliance.
type FindingEvidenceModel struct {
	Asset        FindingAsset        `json:"asset"`
	Capability   FindingCapability   `json:"capability"`
	Activation   FindingActivation   `json:"activation"`
	Evidence     FindingEvidence     `json:"evidence"`
	Verification FindingVerification `json:"verification"`
	PolicyResult string              `json:"policyResult"` // "compliant" | "non_compliant" | "unknown"
}

// AuditCoverage summarizes finding states honestly without inventing a weighted percentage grade.
type AuditCoverage struct {
	TotalItems    int `json:"totalItems"`
	ObservedLive  int `json:"observedLive"`
	Configured    int `json:"configured"`
	Capable       int `json:"capable"`
	ClassicalOnly int `json:"classicalOnly"`
	Unknown       int `json:"unknown"`
}

// AuditFinding records one verifiable host or endpoint observation with explicit evidence kind,
// structured EvidenceModel (v2.6+), and limitations.
type AuditFinding struct {
	ID               string                `json:"id"`
	Category         string                `json:"category"`
	Name             string                `json:"name"`
	Version          string                `json:"version"`
	EvidenceState    string                `json:"evidenceState"`              // v1 compatibility enum: "observed_live" | "configured" | "capable" | "classical_only" | "unknown"
	EvidenceKind     string                `json:"evidenceKind"`               // typed provenance: "negotiated" | "advertised" | "configured" | "binary_capability" | "package_db" | "unknown"
	EvidenceLabel    string                `json:"evidenceLabel"`              // human-readable label
	Method           string                `json:"method"`
	Source           string                `json:"source"`
	Endpoint         string                `json:"endpoint,omitempty"`
	CertVerifyStatus string                `json:"certVerifyStatus,omitempty"` // "verified" | "unverified" | "not_attempted"
	Chrome2027Status string                `json:"chrome2027Status,omitempty"` // "affected_all_paths" | "affected_partial_paths" | "observed_p256_ca" | "not_affected_verified" | "constrained_verified" | "unknown"
	Confidence       string                `json:"confidence"`                 // "high" | "medium" | "low"
	Summary          string                `json:"summary"`
	EvidenceDetail   string                `json:"evidenceDetail"`
	Limitations      string                `json:"limitations"`
	AlgorithmsFound  []string              `json:"algorithmsFound"`
	Remediation      string                `json:"remediation"`
	EvidenceModel    *FindingEvidenceModel `json:"evidenceModel,omitempty"`
}

// ImportedCBOMSource tracks external CycloneDX CBOM provenance merged via `updatetls import-cbom`
// so diff and compliance consumers distinguish external static discovery from live host evidence.
type ImportedCBOMSource struct {
	SourceID       string `json:"sourceId"`
	Tool           string `json:"tool"`
	SpecVersion    string `json:"specVersion"`
	SourceAsset    string `json:"sourceAsset"`
	Timestamp      string `json:"timestamp,omitempty"`
	ComponentCount int    `json:"componentCount"`
}

// XinchuangHostInfo records bounded, read-only Chinese domestic CPU, kernel GM/T crypto,
// and cryptographic middleware/accelerator presence metadata (zero dlopen, zero key/PIN access).
type XinchuangHostInfo struct {
	Provenance       string   `json:"provenance"` // "live_host" | "host_root" | "unavailable"
	CPUVendor        string   `json:"cpuVendor,omitempty"`
	CPUModel         string   `json:"cpuModel,omitempty"`
	CPUFlagsGM       []string `json:"cpuFlagsGm,omitempty"`
	GMKernelStatus   string   `json:"gmKernelStatus,omitempty"` // "available" | "partial" | "not_observed" | "unknown"
	SM2Drivers       []string `json:"sm2Drivers,omitempty"`
	SM3Drivers       []string `json:"sm3Drivers,omitempty"`
	SM4Drivers       []string `json:"sm4Drivers,omitempty"`
	ZUCDrivers       []string `json:"zucDrivers,omitempty"`
	SM4HWAccel       []string `json:"sm4HwAccel,omitempty"`
	PKCS11Modules    []string `json:"pkcs11Modules,omitempty"`
	SDFMiddleware    []string `json:"sdfMiddleware,omitempty"`
	PCIAccelerators  []string `json:"pciAccelerators,omitempty"`
	Truncated        bool     `json:"truncated,omitempty"`
	Notes            []string `json:"notes,omitempty"`
}

// MiPingTrackSummary reports independent GM/T compliance vs PQC readiness summaries
// without conflating classical SM2/TLCP with post-quantum security.
type MiPingTrackSummary struct {
	Track  string `json:"track"`  // "gm-commercial" | "pqc-readiness"
	Status string `json:"status"` // "evidence_observed" | "evidence_partial" | "gap_detected" | "manual_review_required"
	Detail string `json:"detail"`
}

// MiPingControl maps objective host/network findings onto a GB/T 39786-2021 / GM/T 0115-2021 technical check.
type MiPingControl struct {
	ControlID   string   `json:"controlId"`   // "NET-01" | "NET-02" | "NET-03" | "NET-04" | "DEV-01"
	Layer       string   `json:"layer"`       // "网络和通信安全" | "设备和计算安全"
	Title       string   `json:"title"`
	TitleEn     string   `json:"titleEn"`
	Status      string   `json:"status"`      // "evidence_observed" | "evidence_partial" | "gap_detected" | "manual_review_required"
	EvidenceIDs []string `json:"evidenceIds,omitempty"`
	Summary     string   `json:"summary"`
	GapReason   string   `json:"gapReason,omitempty"`
	ManualNote  string   `json:"manualNote,omitempty"`
}

// MiPingAssessment provides structured GB/T 39786-2021 & GM/T 0115-2021 technical self-check evidence mapping.
// It deliberately omits synthetic percentage scores and never replaces formal accredited assessment.
type MiPingAssessment struct {
	Schema       string               `json:"schema"`
	Standard     string               `json:"standard"`
	Disclaimer   string               `json:"disclaimer"`
	DisclaimerEn string               `json:"disclaimerEn"`
	Tracks       []MiPingTrackSummary `json:"tracks"`
	Controls     []MiPingControl      `json:"controls"`
}

// HostAuditReport is the canonical offline audit payload (updatetls.audit.v1, additive v2.6-v2.12 metadata).
type HostAuditReport struct {
	Schema          string               `json:"schema"`
	RulesVersion    string               `json:"rulesVersion,omitempty"`
	ProbeVersion    string               `json:"probeVersion"`
	ClientProfile   string               `json:"clientProfile"`
	GoRuntime       string               `json:"goRuntime"`
	RedactionMode   string               `json:"redactionMode"` // "none" | "host" | "full"
	EvaluatedPolicy string               `json:"evaluatedPolicy,omitempty"`
	AssetIdentity   *HostAssetIdentity   `json:"assetIdentity,omitempty"`
	Hostname        string               `json:"hostname"`
	OS              string               `json:"os"`
	Kernel          string               `json:"kernel"`
	Arch            string               `json:"arch"`
	ScannedAt       string               `json:"scannedAt"`
	PrivacyBoundary string               `json:"privacyBoundary"`
	NamespaceNote   string               `json:"namespaceNote,omitempty"`
	Xinchuang       *XinchuangHostInfo   `json:"xinchuang,omitempty"`
	MiPing          *MiPingAssessment    `json:"miping,omitempty"`
	ImportedSources []ImportedCBOMSource `json:"importedSources,omitempty"`
	Coverage        AuditCoverage        `json:"coverage"`
	ListenersFound  []string             `json:"listenersFound"`
	Warnings        []string             `json:"warnings,omitempty"`
	Findings        []AuditFinding       `json:"findings"`
}

// BuildStableAssetIdentity computes a deterministic, privacy-preserving host AssetID using
// machine-id (preferred) or hostname combined with an optional organization salt via HMAC-SHA256.
func BuildStableAssetIdentity(hostname, machineID, salt string, redacted bool) *HostAssetIdentity {
	prefix := "host-"
	if strings.HasPrefix(hostname, "container:") {
		prefix = "container-"
	}
	seed := strings.TrimSpace(machineID)
	src := "machine-id"
	if seed == "" {
		seed = strings.ToLower(strings.TrimSpace(hostname))
		src = "hostname"
	}
	if seed == "" {
		seed = "unknown-host"
	}

	var digest []byte
	cleanSalt := strings.TrimSpace(salt)
	if cleanSalt != "" {
		mac := hmac.New(sha256.New, []byte(cleanSalt))
		mac.Write([]byte("updatetls-asset-v1:" + seed))
		digest = mac.Sum(nil)
		src += "-hmac"
	} else {
		sum := sha256.Sum256([]byte("updatetls-asset-v1:" + seed))
		digest = sum[:]
		src += "-hash"
	}

	return &HostAssetIdentity{
		AssetID:        prefix + hex.EncodeToString(digest[:8]),
		IdentitySource: src,
		Redacted:       redacted,
		ScanID:         newRandomUUIDv4(),
	}
}

func newRandomUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// RecomputeCoverage recalculates Coverage counters deterministically from Findings.
func (r *HostAuditReport) RecomputeCoverage() {
	cov := AuditCoverage{TotalItems: len(r.Findings)}
	for _, f := range r.Findings {
		switch f.EvidenceState {
		case "observed_live":
			cov.ObservedLive++
		case "configured":
			cov.Configured++
		case "capable":
			cov.Capable++
		case "classical_only":
			cov.ClassicalOnly++
		default:
			cov.Unknown++
		}
	}
	r.Coverage = cov
}

// PopulateEvidenceModels ensures every AuditFinding carries an honest, structured FindingEvidenceModel
// without overriding findings that already built a custom model.
func (r *HostAuditReport) PopulateEvidenceModels() {
	for i := range r.Findings {
		f := &r.Findings[i]
		if f.EvidenceModel != nil {
			continue
		}
		f.EvidenceModel = DeriveEvidenceModel(f)
	}
}

// DeriveEvidenceModel derives a conservative, structured FindingEvidenceModel from an AuditFinding.
func DeriveEvidenceModel(f *AuditFinding) *FindingEvidenceModel {
	if f == nil {
		return nil
	}
	em := &FindingEvidenceModel{
		Asset: FindingAsset{
			Type:      inferAssetType(f),
			Product:   f.Name,
			Runtime:   f.Version,
			ServiceID: f.ID,
		},
		Capability: FindingCapability{
			Status:     "unknown",
			Scope:      inferCapabilityScope(f),
			Algorithms: append([]string(nil), f.AlgorithmsFound...),
		},
		Activation: FindingActivation{Status: "unknown"},
		Evidence: FindingEvidence{
			Type:       inferEvidenceType(f),
			Confidence: f.Confidence,
		},
		Verification: FindingVerification{Status: "not_tested"},
		PolicyResult: "unknown",
	}

	switch f.EvidenceKind {
	case "negotiated":
		em.Verification.Status = "negotiated"
		if f.EvidenceState == "observed_live" {
			em.Capability.Status = "supported"
			em.Activation.Status = "enabled"
			// PolicyResult stays "unknown" until an explicit policy engine evaluates the target.
		} else if f.EvidenceState == "classical_only" {
			// A single classical negotiation under one client profile cannot rule out PQC under other profiles
			// or assert policy non-compliance without an explicit policy (Codex P1-2).
			em.Capability.Status = "unknown"
			em.Activation.Status = "unknown"
		} else {
			em.Verification.Status = "failed"
		}
	case "advertised":
		// SSH KEXINIT advertisement proves the daemon advertises KEX algorithms, NOT a completed negotiated session.
		em.Verification.Status = "advertised_only"
		if f.EvidenceState == "observed_live" || f.EvidenceState == "capable" {
			// Covers both standardized ML-KEM (observed_live) and interim sntrup761x25519 (capable) advertisements (Codex P2-5).
			em.Capability.Status = "supported"
			em.Activation.Status = "advertised"
		} else if f.EvidenceState == "classical_only" {
			em.Capability.Status = "unknown"
			em.Activation.Status = "disabled"
		} else {
			em.Verification.Status = "failed"
		}
	case "configured":
		em.Verification.Status = "not_tested"
		if f.EvidenceState == "configured" {
			em.Capability.Status = "inferred"
			em.Activation.Status = "enabled"
		} else if f.EvidenceState == "classical_only" {
			em.Capability.Status = "inferred"
			em.Activation.Status = "disabled"
		}
	case "binary_capability":
		em.Verification.Status = "not_tested"
		em.Activation.Status = "unknown"
		if f.EvidenceState == "capable" || f.EvidenceState == "classical_only" {
			em.Capability.Status = "inferred"
		}
	case "package_db":
		em.Verification.Status = "not_tested"
		em.Activation.Status = "unknown"
		if f.EvidenceState == "capable" || f.EvidenceState == "classical_only" {
			em.Capability.Status = "inferred"
		}
	default:
		// Keep Capability, Activation, and PolicyResult conservative ("unknown") unless explicit evidence & policy exist.
	}

	return em
}

func inferAssetType(f *AuditFinding) string {
	cat := strings.ToLower(f.Category)
	switch {
	case strings.Contains(cat, "package"):
		return "package"
	case strings.Contains(cat, "listening") || strings.Contains(cat, "runtime memory"):
		return "process"
	case strings.Contains(cat, "config"):
		return "config"
	case strings.Contains(cat, "live"):
		return "endpoint"
	case strings.Contains(cat, "policy"):
		return "system_policy"
	case strings.Contains(cat, "container"):
		return "container"
	default:
		return "binary"
	}
}

func inferCapabilityScope(f *AuditFinding) string {
	low := strings.ToLower(f.Method + " " + f.Category)
	switch {
	case strings.Contains(low, "buildinfo"):
		return "toolchain"
	case strings.Contains(low, "package") || strings.Contains(low, "dpkg") || strings.Contains(low, "apk") || strings.Contains(low, "rpm"):
		return "package"
	case strings.Contains(low, "config") || strings.Contains(low, "policy"):
		return "config"
	case strings.Contains(low, "tls") || strings.Contains(low, "ssh") || strings.Contains(low, "postgres"):
		if f.EvidenceKind == "negotiated" || f.EvidenceKind == "advertised" {
			return "protocol"
		}
		return "library"
	default:
		return "library"
	}
}

func inferEvidenceType(f *AuditFinding) string {
	switch f.EvidenceKind {
	case "negotiated":
		return "live_negotiation"
	case "advertised":
		return "protocol_advertisement"
	case "configured":
		return "static_config"
	case "package_db":
		return "package_db"
	case "binary_capability":
		low := strings.ToLower(f.Method)
		if strings.Contains(low, "buildinfo") || strings.Contains(low, "elf") {
			return "build_metadata"
		}
		if strings.Contains(low, "maps") {
			return "runtime_maps"
		}
		return "cli_probe"
	default:
		if strings.Contains(strings.ToLower(f.Method), "skipped") {
			return "not_inspected"
		}
		return "unknown"
	}
}
