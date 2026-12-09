package report

const AuditSchemaVersion = "updatetls.audit.v1"

// AuditCoverage summarizes finding states honestly without inventing a weighted percentage grade.
type AuditCoverage struct {
	TotalItems    int `json:"totalItems"`
	ObservedLive  int `json:"observedLive"`
	Configured    int `json:"configured"`
	Capable       int `json:"capable"`
	ClassicalOnly int `json:"classicalOnly"`
	Unknown       int `json:"unknown"`
}

// AuditFinding records one verifiable host or endpoint observation with explicit evidence kind and limitations.
type AuditFinding struct {
	ID               string   `json:"id"`
	Category         string   `json:"category"`
	Name             string   `json:"name"`
	Version          string   `json:"version"`
	EvidenceState    string   `json:"evidenceState"`              // v1 compatibility enum: "observed_live" | "configured" | "capable" | "classical_only" | "unknown"
	EvidenceKind     string   `json:"evidenceKind"`               // typed provenance: "negotiated" | "advertised" | "configured" | "binary_capability" | "unknown"
	EvidenceLabel    string   `json:"evidenceLabel"`              // human-readable label (never claims "Classical Only" from one attempt)
	Method           string   `json:"method"`
	Source           string   `json:"source"`
	Endpoint         string   `json:"endpoint,omitempty"`
	CertVerifyStatus string   `json:"certVerifyStatus,omitempty"` // "verified" | "unverified" | "not_attempted"
	Confidence       string   `json:"confidence"`                 // "high" | "medium" | "low"
	Summary          string   `json:"summary"`
	EvidenceDetail   string   `json:"evidenceDetail"`
	Limitations      string   `json:"limitations"`
	AlgorithmsFound  []string `json:"algorithmsFound"`
	Remediation      string   `json:"remediation"`
}

// HostAuditReport is the canonical offline audit payload (updatetls.audit.v1).
type HostAuditReport struct {
	Schema          string         `json:"schema"`
	RulesVersion    string         `json:"rulesVersion,omitempty"`
	ProbeVersion    string         `json:"probeVersion"`
	ClientProfile   string         `json:"clientProfile"`
	GoRuntime       string         `json:"goRuntime"`
	RedactionMode   string         `json:"redactionMode"` // "none" | "host" | "full"
	Hostname        string         `json:"hostname"`
	OS              string         `json:"os"`
	Kernel          string         `json:"kernel"`
	Arch            string         `json:"arch"`
	ScannedAt       string         `json:"scannedAt"`
	PrivacyBoundary string         `json:"privacyBoundary"`
	NamespaceNote   string         `json:"namespaceNote,omitempty"`
	Coverage        AuditCoverage  `json:"coverage"`
	ListenersFound  []string       `json:"listenersFound"`
	Warnings        []string       `json:"warnings,omitempty"`
	Findings        []AuditFinding `json:"findings"`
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
