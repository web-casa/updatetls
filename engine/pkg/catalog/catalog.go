package catalog

import (
	_ "embed"
	"encoding/json"
	"fmt"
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

//go:embed data/recipe-templates.json
var RecipeTemplatesJSON []byte

//go:embed data/vendors.json
var VendorsJSON []byte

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

type MatrixEvidence struct {
	Source            string `json:"source"`
	URL               string `json:"url"`
	VerifiedAt        string `json:"verifiedAt,omitempty"`
	HumanVerifiedAt   string `json:"humanVerifiedAt,omitempty"`
	UpstreamCheckedAt string `json:"upstreamCheckedAt,omitempty"`
}

type MatrixEntry struct {
	Slug                  string            `json:"slug"`
	Name                  string            `json:"name"`
	Category              string            `json:"category"`
	Topic                 string            `json:"topic,omitempty"`
	DocPath               string            `json:"docPath,omitempty"`
	Status                string            `json:"status"`
	MinPqcVersion         string            `json:"minPqcVersion"`
	DefaultEnabledVersion string            `json:"defaultEnabledVersion"`
	VerificationTier      string            `json:"verificationTier"`
	VersionCommand        string            `json:"versionCommand,omitempty"`
	Identifiers           MatrixIdentifiers `json:"identifiers,omitempty"`
	Evidence              MatrixEvidence    `json:"evidence,omitempty"`
	PackageRules          *PackageRule      `json:"packageRules,omitempty"`
	VersionRanges         *VersionRangeSpec `json:"versionRanges,omitempty"`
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

// LoadMatrix parses and caches the embedded pqc-matrix.json catalog, returning a safe copy of Items.
func LoadMatrix() MatrixDoc {
	onceMatrix.Do(func() {
		_ = json.Unmarshal(MatrixJSON, &parsedDoc)
	})
	out := parsedDoc
	if len(parsedDoc.Items) > 0 {
		out.Items = make([]MatrixEntry, len(parsedDoc.Items))
		copy(out.Items, parsedDoc.Items)
	}
	return out
}

// EvaluatePackage evaluates an OS package (name + leading major.minor) by delegating directly
// to EvaluateVersion so legacy callers and new callers share one canonical versionRanges engine.
func EvaluatePackage(pkgName string, major, minor int, hasVer bool) PackageVerdict {
	low := strings.ToLower(strings.TrimSpace(pkgName))
	if low == "" {
		return PackageVerdict{}
	}
	ver := ""
	if hasVer {
		ver = fmt.Sprintf("%d.%d", major, minor)
	}
	v := EvaluateVersion(VersionEvalRequest{
		Product:   low,
		Version:   ver,
		Ecosystem: "dpkg",
	})
	if !v.Matched {
		return PackageVerdict{}
	}
	return PackageVerdict{
		Matched:          true,
		MatrixSlug:       v.MatrixSlug,
		EvidenceState:    v.EvidenceState,
		CapabilityStatus: v.CapabilityStatus,
		Label:            v.Label,
		Algorithms:       v.Algorithms,
	}
}
