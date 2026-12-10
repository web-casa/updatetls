package catalog

import (
	_ "embed"
	"encoding/json"
	"strings"
	"sync"
)

// Single canonical embedded copy of UpdateTLS Data shared by Go CLI probe, MCP server, and policy checks.
// Byte-identical parity with root data/*.json is enforced by scripts/validate-data.mjs in CI.

//go:embed data/pqc-matrix.json
var MatrixJSON []byte

//go:embed data/tls-policies.json
var PoliciesJSON []byte

//go:embed data/standards.json
var StandardsJSON []byte

//go:embed data/verified-recipes.json
var VerifiedRecipesJSON []byte

type PackageRule struct {
	Packages          []string `json:"packages"`
	PQCMinMajor       int      `json:"pqcMinMajor"`
	PQCMinMinor       int      `json:"pqcMinMinor"`
	PQCAlgorithms     []string `json:"pqcAlgorithms"`
	PQCLabel          string   `json:"pqcLabel"`
	InterimMinMajor   int      `json:"interimMinMajor,omitempty"`
	InterimMinMinor   int      `json:"interimMinMinor,omitempty"`
	InterimAlgorithms []string `json:"interimAlgorithms,omitempty"`
	InterimLabel      string   `json:"interimLabel,omitempty"`
	BelowLabel        string   `json:"belowLabel"`
	LegacyPackages    []string `json:"legacyPackages,omitempty"`
	LegacyLabel       string   `json:"legacyLabel,omitempty"`
}

type MatrixIdentifiers struct {
	CPE      string   `json:"cpe,omitempty"`
	Repology string   `json:"repology,omitempty"`
	PURL     string   `json:"purl,omitempty"`
	Packages []string `json:"packages,omitempty"`
}

type MatrixEntry struct {
	Slug                  string            `json:"slug"`
	Name                  string            `json:"name"`
	Category              string            `json:"category"`
	Status                string            `json:"status"`
	MinPqcVersion         string            `json:"minPqcVersion"`
	DefaultEnabledVersion string            `json:"defaultEnabledVersion"`
	VerificationTier      string            `json:"verificationTier"`
	VersionCommand        string            `json:"versionCommand,omitempty"`
	Identifiers           MatrixIdentifiers `json:"identifiers,omitempty"`
	PackageRules          *PackageRule      `json:"packageRules,omitempty"`
	Summary               map[string]string `json:"summary"`
	Gotcha                map[string]string `json:"gotcha"`
	UpgradePath           map[string]string `json:"upgradePath"`
	VerifyCommand         string            `json:"verifyCommand"`
}

type MatrixDoc struct {
	Schema            string        `json:"schema"`
	DataVersion       string        `json:"dataVersion"`
	UpdatedAt         string        `json:"updatedAt"`
	HumanVerifiedAt   string        `json:"humanVerifiedAt"`
	UpstreamCheckedAt string        `json:"upstreamCheckedAt"`
	Items             []MatrixEntry `json:"items"`
}

type PackageVerdict struct {
	Matched          bool
	MatrixSlug       string
	EvidenceState    string   // "capable" | "unknown"
	CapabilityStatus string   // "inferred" | "unknown"
	Label            string
	Algorithms       []string
}

var (
	onceMatrix sync.Once
	parsedDoc  MatrixDoc
)

// LoadMatrix parses and caches the embedded pqc-matrix.json catalog.
func LoadMatrix() MatrixDoc {
	onceMatrix.Do(func() {
		_ = json.Unmarshal(MatrixJSON, &parsedDoc)
	})
	return parsedDoc
}

// EvaluatePackage evaluates an OS package (name + leading major.minor) against the embedded
// pqc-matrix.json packageRules so CLI discovery and web Matrix share a single source of truth.
func EvaluatePackage(pkgName string, major, minor int, hasVer bool) PackageVerdict {
	low := strings.ToLower(strings.TrimSpace(pkgName))
	if low == "" {
		return PackageVerdict{}
	}
	doc := LoadMatrix()
	for _, item := range doc.Items {
		r := item.PackageRules
		if r == nil {
			continue
		}
		for _, lp := range r.LegacyPackages {
			if strings.EqualFold(low, lp) {
				return PackageVerdict{
					Matched:          true,
					MatrixSlug:       item.Slug,
					EvidenceState:    "unknown",
					CapabilityStatus: "inferred",
					Label:            r.LegacyLabel,
					Algorithms:       []string{},
				}
			}
		}
		matchedPkg := false
		for _, p := range r.Packages {
			if strings.EqualFold(low, p) {
				matchedPkg = true
				break
			}
		}
		if !matchedPkg {
			continue
		}
		if !hasVer {
			return PackageVerdict{
				Matched:          true,
				MatrixSlug:       item.Slug,
				EvidenceState:    "unknown",
				CapabilityStatus: "unknown",
				Label:            "Installed Package (Version Unparsed)",
				Algorithms:       []string{},
			}
		}
		if major > r.PQCMinMajor || (major == r.PQCMinMajor && minor >= r.PQCMinMinor) {
			return PackageVerdict{
				Matched:          true,
				MatrixSlug:       item.Slug,
				EvidenceState:    "capable",
				CapabilityStatus: "inferred",
				Label:            r.PQCLabel,
				Algorithms:       append([]string(nil), r.PQCAlgorithms...),
			}
		}
		if r.InterimMinMajor > 0 && (major > r.InterimMinMajor || (major == r.InterimMinMajor && minor >= r.InterimMinMinor)) {
			return PackageVerdict{
				Matched:          true,
				MatrixSlug:       item.Slug,
				EvidenceState:    "capable",
				CapabilityStatus: "inferred",
				Label:            r.InterimLabel,
				Algorithms:       append([]string(nil), r.InterimAlgorithms...),
			}
		}
		// Conservative: upstream version below threshold cannot rule out distro backports (e.g., RHEL 9.6 OpenSSL 3.2.2)
		return PackageVerdict{
			Matched:          true,
			MatrixSlug:       item.Slug,
			EvidenceState:    "unknown",
			CapabilityStatus: "inferred",
			Label:            r.BelowLabel,
			Algorithms:       []string{},
		}
	}
	return PackageVerdict{}
}
