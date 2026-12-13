package catalog

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// VersionRequirement expresses an underlying library/runtime dependency that cannot be proved from
// a downstream package version alone (e.g. nginx/postgresql requiring linked OpenSSL 3.5+).
type VersionRequirement struct {
	Product    string `json:"product"`
	MinVersion string `json:"minVersion"`
	Note       string `json:"note,omitempty"`
}

// VersionRule defines one ordered version-range rule inside a canonical product family.
type VersionRule struct {
	ID            string   `json:"id"`
	Min           string   `json:"min,omitempty"`
	MaxExclusive  string   `json:"maxExclusive,omitempty"`
	DistroMatch   []string `json:"distroMatch,omitempty"`
	PackageMatch  []string `json:"packageMatch,omitempty"`
	State         string   `json:"state"`         // default_enabled | capable | possible_backport | interim | conditional | unsupported | unknown
	EvidenceState string   `json:"evidenceState"` // capable | unknown | classical_only
	ArticleSlug   string   `json:"articleSlug,omitempty"`
	Algorithms    []string `json:"algorithms,omitempty"`
	Label         string   `json:"label"`
	Note          string   `json:"note,omitempty"`
}

// VersionRangeSpec holds machine-readable version range rules owned by a single canonical product family.
type VersionRangeSpec struct {
	ProductFamily  string               `json:"productFamily"`
	DelegatesTo    string               `json:"delegatesTo,omitempty"`
	Scheme         string               `json:"scheme,omitempty"` // semver | openssl | openssh | go | numeric
	ServiceManaged bool                 `json:"serviceManaged,omitempty"`
	Packages       []string             `json:"packages,omitempty"`
	Aliases        []string             `json:"aliases,omitempty"`
	LegacyPackages []string             `json:"legacyPackages,omitempty"`
	LegacyLabel    string               `json:"legacyLabel,omitempty"`
	Requires       []VersionRequirement `json:"requires,omitempty"`
	Rules          []VersionRule        `json:"rules,omitempty"`
}

// VersionEvalRequest is the typed input to EvaluateVersion (shared by Go host audit, CLI, MCP, and API).
type VersionEvalRequest struct {
	Product   string `json:"product"`
	Version   string `json:"version"`
	Distro    string `json:"distro,omitempty"`
	Ecosystem string `json:"ecosystem,omitempty"` // dpkg | rpm | apk | cargo | gomod | npm | pypi | ""
}

// VersionVerdict is the versioned machine-readable verdict contract separating capability, activation,
// parse confidence, dependencies, and evidence provenance (Codex P1-4).
type VersionVerdict struct {
	Schema            string               `json:"schema"`
	Matched           bool                 `json:"matched"`
	ProductFamily     string               `json:"productFamily,omitempty"`
	MatrixSlug        string               `json:"matrixSlug,omitempty"`
	DocPath           string               `json:"docPath,omitempty"`
	RawVersion        string               `json:"rawVersion"`
	NormalizedVersion string               `json:"normalizedVersion,omitempty"`
	ParseConfidence   string               `json:"parseConfidence"` // exact | upstream_extracted | unparseable
	State             string               `json:"state"`           // default_enabled | capable | possible_backport | interim | conditional | unsupported | unknown
	EvidenceState     string               `json:"evidenceState"`   // capable | unknown | classical_only
	CapabilityStatus  string               `json:"capabilityStatus"`
	ActivationStatus  string               `json:"activationStatus"` // always "unknown" from version metadata alone
	MatchedRuleID     string               `json:"matchedRuleId,omitempty"`
	Algorithms        []string             `json:"algorithms"`
	Requires          []VersionRequirement `json:"requires,omitempty"`
	Label             string               `json:"label"`
	Limitations       string               `json:"limitations"`
	EvidenceURL       string               `json:"evidenceUrl,omitempty"`
	LastReviewed      string               `json:"lastReviewed,omitempty"`
}

type parsedVersion struct {
	nums              [4]int
	isPrerelease      bool
	upstreamExtracted bool
	normalized        string
	valid             bool
}

var (
	reEpochPrefix       = regexp.MustCompile(`^\d+:(.+)$`)
	rePrereleaseTag     = regexp.MustCompile(`(?i)^(?:alpha|beta|rc|dev|pre|snapshot)`)
	reDistroRev         = regexp.MustCompile(`^(?:\d+(?:[a-zA-Z.+~][a-zA-Z0-9._~+-]*)?|r\d+)$`)
	reExplicitDistroRev = regexp.MustCompile(`(?i)^(?:\d+[a-zA-Z.+~]*(?:deb|ubuntu|el\d|fc\d|alpine|suse|oe\d|amzn|rhel|rocky|alma)[a-zA-Z0-9._~+-]*|r\d+)$`)
	reOpenSSHVer        = regexp.MustCompile(`^(\d+)\.(\d+)(?:p(\d+))?(?:[-~]([a-zA-Z0-9._-]+))?$`)
	reOpenSSLVer        = regexp.MustCompile(`^(\d+)\.(\d+)(?:\.(\d+))?([a-z])?(?:[-~]([a-zA-Z0-9._-]+))?$`)
	reGoVer             = regexp.MustCompile(`^(\d+)\.(\d+)(?:\.(\d+))?(?:(rc|beta|alpha)(\d+))?(?:[-~]([a-zA-Z0-9._-]+))?$`)
	reSemverNum         = regexp.MustCompile(`^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:[-~]([a-zA-Z0-9._-]+))?(?:\+([a-zA-Z0-9._-]+))?$`)
	reCodeITLibsslQuic  = regexp.MustCompile(`^libssl-quic\d+(?:\.\d+)*$`)
	rePostgresMajorPkg  = regexp.MustCompile(`^postgresql-\d+$`)
)

func normalizeDynamicPkgKey(low string) string {
	if reCodeITLibsslQuic.MatchString(low) {
		return "libssl-quic"
	}
	if rePostgresMajorPkg.MatchString(low) {
		return "postgresql"
	}
	return low
}

const maxVersionComponent = 999_999_999

func parseBoundedUint(s string) (int, bool) {
	if s == "" {
		return 0, true
	}
	if len(s) > 9 {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > maxVersionComponent {
		return 0, false
	}
	return n, true
}

func isPkgEcosystem(eco string) bool {
	switch strings.ToLower(strings.TrimSpace(eco)) {
	case "dpkg", "rpm", "apk":
		return true
	default:
		return false
	}
}

func parseTypedVersion(raw, scheme, ecosystem string) parsedVersion {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 128 {
		return parsedVersion{}
	}

	// Strip unambiguous product prefixes before parsing
	switch scheme {
	case "go":
		if strings.HasPrefix(strings.ToLower(s), "go") && len(s) > 2 && s[2] >= '0' && s[2] <= '9' {
			s = s[2:]
		}
	case "openssh":
		low := strings.ToLower(s)
		if strings.HasPrefix(low, "openssh_") {
			s = s[8:]
		} else if strings.HasPrefix(low, "openssh-") {
			s = s[8:]
		}
	case "openssl":
		if strings.HasPrefix(strings.ToLower(s), "openssl ") {
			s = strings.TrimSpace(s[8:])
		}
	}
	if len(s) > 1 && (s[0] == 'v' || s[0] == 'V') && s[1] >= '0' && s[1] <= '9' {
		s = s[1:]
	}

	// Strip trailing space-separated banner notes (e.g. "3.5.5 8 Apr 2025")
	if idx := strings.IndexAny(s, " \t"); idx > 0 {
		s = s[:idx]
	}

	explicitPkgEco := isPkgEcosystem(ecosystem)
	omittedEco := strings.TrimSpace(ecosystem) == ""
	extracted := false

	// Strip Debian/RPM epoch & distro packaging revisions:
	// - Under explicit OS package ecosystem (dpkg/rpm/apk): any numeric distro revision (e.g. -1, -2, -1deb13u1)
	// - When ecosystem is omitted: ONLY unambiguous distro-fingerprinted revisions (e.g. -1deb13u1, -6.el9_6, -r0),
	//   never bare "-1" so semver prereleases like "rustls 0.23.27-1" are never promoted to stable (Codex P1-4).
	if explicitPkgEco || omittedEco {
		if m := reEpochPrefix.FindStringSubmatch(s); len(m) == 2 {
			s = m[1]
			extracted = true
		}
		if dash := strings.IndexByte(s, '-'); dash > 0 {
			tail := s[dash+1:]
			revMatch := (explicitPkgEco && reDistroRev.MatchString(tail)) || (omittedEco && reExplicitDistroRev.MatchString(tail))
			if !rePrereleaseTag.MatchString(tail) && revMatch {
				s = s[:dash]
				extracted = true
			}
		}
		if plus := strings.IndexByte(s, '+'); plus > 0 {
			tail := strings.ToLower(s[plus+1:])
			if explicitPkgEco || strings.HasPrefix(tail, "dfsg") || strings.HasPrefix(tail, "deb") || strings.HasPrefix(tail, "ubuntu") || strings.HasPrefix(tail, "ds") {
				s = s[:plus]
				extracted = true
			}
		}
	}

	switch scheme {
	case "openssh":
		m := reOpenSSHVer.FindStringSubmatch(s)
		if len(m) == 0 {
			return parsedVersion{}
		}
		maj, ok1 := parseBoundedUint(m[1])
		min, ok2 := parseBoundedUint(m[2])
		pat, ok3 := parseBoundedUint(m[3])
		if !ok1 || !ok2 || !ok3 {
			return parsedVersion{}
		}
		isPre := m[4] != ""
		norm := fmt.Sprintf("%d.%dp%d", maj, min, pat)
		if isPre {
			norm += "-" + m[4]
		}
		return parsedVersion{nums: [4]int{maj, min, pat, 0}, isPrerelease: isPre, upstreamExtracted: extracted, normalized: norm, valid: true}

	case "openssl":
		m := reOpenSSLVer.FindStringSubmatch(s)
		if len(m) == 0 {
			return parsedVersion{}
		}
		maj, ok1 := parseBoundedUint(m[1])
		min, ok2 := parseBoundedUint(m[2])
		pat, ok3 := parseBoundedUint(m[3])
		if !ok1 || !ok2 || !ok3 {
			return parsedVersion{}
		}
		letter := 0
		if m[4] != "" {
			letter = int(m[4][0]-'a') + 1
		}
		isPre := m[5] != ""
		norm := fmt.Sprintf("%d.%d.%d", maj, min, pat)
		if m[4] != "" {
			norm += m[4]
		}
		if isPre {
			norm += "-" + m[5]
		}
		return parsedVersion{nums: [4]int{maj, min, pat, letter}, isPrerelease: isPre, upstreamExtracted: extracted, normalized: norm, valid: true}

	case "go":
		m := reGoVer.FindStringSubmatch(s)
		if len(m) == 0 {
			return parsedVersion{}
		}
		maj, ok1 := parseBoundedUint(m[1])
		min, ok2 := parseBoundedUint(m[2])
		pat, ok3 := parseBoundedUint(m[3])
		if !ok1 || !ok2 || !ok3 {
			return parsedVersion{}
		}
		isPre := m[4] != "" || m[6] != ""
		norm := fmt.Sprintf("%d.%d.%d", maj, min, pat)
		if m[4] != "" {
			norm += m[4] + m[5]
		} else if m[6] != "" {
			norm += "-" + m[6]
		}
		return parsedVersion{nums: [4]int{maj, min, pat, 0}, isPrerelease: isPre, upstreamExtracted: extracted, normalized: norm, valid: true}

	default: // semver | numeric
		m := reSemverNum.FindStringSubmatch(s)
		if len(m) == 0 {
			return parsedVersion{}
		}
		p0, ok0 := parseBoundedUint(m[1])
		p1, ok1 := parseBoundedUint(m[2])
		p2, ok2 := parseBoundedUint(m[3])
		p3, ok3 := parseBoundedUint(m[4])
		if !ok0 || !ok1 || !ok2 || !ok3 {
			return parsedVersion{}
		}
		isPre := m[5] != ""
		norm := fmt.Sprintf("%d.%d.%d", p0, p1, p2)
		if m[4] != "" {
			norm = fmt.Sprintf("%d.%d.%d.%d", p0, p1, p2, p3)
		}
		if isPre {
			norm += "-" + m[5]
		}
		return parsedVersion{nums: [4]int{p0, p1, p2, p3}, isPrerelease: isPre, upstreamExtracted: extracted, normalized: norm, valid: true}
	}
}

func compareParsed(a, b parsedVersion) int {
	for i := 0; i < 4; i++ {
		if a.nums[i] != b.nums[i] {
			if a.nums[i] < b.nums[i] {
				return -1
			}
			return 1
		}
	}
	if a.isPrerelease != b.isPrerelease {
		if a.isPrerelease {
			return -1
		}
		return 1
	}
	return 0
}

type versionIndex struct {
	bySlug          map[string]*MatrixEntry
	ownerByKey      map[string]*MatrixEntry
	legacyOwnerByPk map[string]*MatrixEntry
	trackedPkgs     map[string]bool
}

var (
	onceVIndex sync.Once
	vIndex     versionIndex
)

func getVersionIndex() *versionIndex {
	onceVIndex.Do(func() {
		doc := LoadMatrix()
		idx := versionIndex{
			bySlug:          make(map[string]*MatrixEntry, len(doc.Items)),
			ownerByKey:      make(map[string]*MatrixEntry, len(doc.Items)*4),
			legacyOwnerByPk: make(map[string]*MatrixEntry, 8),
			trackedPkgs:     make(map[string]bool, 80),
		}
		for i := range doc.Items {
			it := &doc.Items[i]
			idx.bySlug[strings.ToLower(it.Slug)] = it
		}
		for i := range doc.Items {
			it := &doc.Items[i]
			vr := it.VersionRanges
			if vr == nil || vr.DelegatesTo != "" {
				continue
			}
			reg := func(k string) {
				low := strings.ToLower(strings.TrimSpace(k))
				if low != "" {
					idx.ownerByKey[low] = it
				}
			}
			reg(it.Slug)
			reg(vr.ProductFamily)
			for _, a := range vr.Aliases {
				reg(a)
			}
			for _, p := range vr.Packages {
				low := strings.ToLower(strings.TrimSpace(p))
				if low != "" {
					idx.ownerByKey[low] = it
					idx.trackedPkgs[low] = true
				}
			}
			for _, lp := range vr.LegacyPackages {
				low := strings.ToLower(strings.TrimSpace(lp))
				if low != "" {
					idx.legacyOwnerByPk[low] = it
					idx.trackedPkgs[low] = true
				}
			}
		}
		vIndex = idx
	})
	return &vIndex
}

// IsTrackedPackage reports whether an OS package name is tracked by the embedded pqc-matrix.json catalog.
func IsTrackedPackage(pkgName string) bool {
	low := strings.ToLower(strings.TrimSpace(pkgName))
	if low == "" {
		return false
	}
	idx := getVersionIndex()
	if idx.trackedPkgs[low] {
		return true
	}
	norm := normalizeDynamicPkgKey(low)
	return norm != low && idx.trackedPkgs[norm]
}

// EvaluateVersion evaluates a product/package + version against the canonical machine-readable
// versionRanges in embedded data/pqc-matrix.json.
func EvaluateVersion(req VersionEvalRequest) VersionVerdict {
	rawProdKey := strings.ToLower(strings.TrimSpace(req.Product))
	normProdKey := normalizeDynamicPkgKey(rawProdKey)
	distroKey := strings.ToLower(strings.TrimSpace(req.Distro))
	rawVer := strings.TrimSpace(req.Version)

	verdict := VersionVerdict{
		Schema:           "updatetls.version-verdict.v1",
		Matched:          false,
		RawVersion:       rawVer,
		ParseConfidence:  "unparseable",
		State:            "unknown",
		EvidenceState:    "unknown",
		CapabilityStatus: "unknown",
		ActivationStatus: "unknown",
		Algorithms:       []string{},
		Label:            "Unmatched Product",
		Limitations:      "Version-based inference reflects upstream/packaged capability only and cannot prove runtime activation or live TLS negotiation.",
	}
	if rawProdKey == "" {
		return verdict
	}

	idx := getVersionIndex()

	// 1. Legacy packages (e.g. libssl1.1) match explicitly before version parsing (exact key first, normalized fallback)
	legacyOwner, ok := idx.legacyOwnerByPk[rawProdKey]
	if !ok && normProdKey != rawProdKey {
		legacyOwner, ok = idx.legacyOwnerByPk[normProdKey]
	}
	if ok && legacyOwner.VersionRanges != nil {
		owner := legacyOwner
		vr := owner.VersionRanges
		verdict.Matched = true
		verdict.ProductFamily = vr.ProductFamily
		verdict.MatrixSlug = owner.Slug
		verdict.DocPath = owner.DocPath
		verdict.State = "unsupported"
		verdict.EvidenceState = "unknown"
		verdict.CapabilityStatus = "inferred"
		verdict.MatchedRuleID = vr.ProductFamily + "-legacy-package"
		verdict.Label = vr.LegacyLabel
		verdict.EvidenceURL = owner.Evidence.URL
		verdict.LastReviewed = owner.Evidence.HumanVerifiedAt
		if parsed := parseTypedVersion(rawVer, vr.Scheme, req.Ecosystem); parsed.valid {
			verdict.NormalizedVersion = parsed.normalized
			if parsed.upstreamExtracted {
				verdict.ParseConfidence = "upstream_extracted"
			} else {
				verdict.ParseConfidence = "exact"
			}
		}
		return verdict
	}

	// 2. Resolve canonical product family owner (exact raw key first, then dynamic normalized fallback, then delegatesTo)
	owner := idx.ownerByKey[rawProdKey]
	if owner == nil && normProdKey != rawProdKey {
		owner = idx.ownerByKey[normProdKey]
	}
	if owner == nil {
		if direct, ok := idx.bySlug[rawProdKey]; ok && direct.VersionRanges != nil && direct.VersionRanges.DelegatesTo != "" {
			owner = idx.bySlug[strings.ToLower(direct.VersionRanges.DelegatesTo)]
		} else if normProdKey != rawProdKey {
			if directNorm, ok2 := idx.bySlug[normProdKey]; ok2 && directNorm.VersionRanges != nil && directNorm.VersionRanges.DelegatesTo != "" {
				owner = idx.bySlug[strings.ToLower(directNorm.VersionRanges.DelegatesTo)]
			}
		}
	}
	if owner == nil || owner.VersionRanges == nil {
		return verdict
	}

	vr := owner.VersionRanges
	verdict.Matched = true
	verdict.ProductFamily = vr.ProductFamily
	verdict.MatrixSlug = owner.Slug
	verdict.DocPath = owner.DocPath
	verdict.EvidenceURL = owner.Evidence.URL
	verdict.LastReviewed = owner.Evidence.HumanVerifiedAt
	if len(vr.Requires) > 0 {
		verdict.Requires = append([]VersionRequirement(nil), vr.Requires...)
	}

	// 3. Parse version strictly under the product family's declared scheme
	parsed := parseTypedVersion(rawVer, vr.Scheme, req.Ecosystem)
	if !parsed.valid {
		verdict.ParseConfidence = "unparseable"
		verdict.State = "unknown"
		verdict.EvidenceState = "unknown"
		verdict.CapabilityStatus = "unknown"
		verdict.Label = "Version Unparseable (Cannot Evaluate)"
		return verdict
	}
	verdict.NormalizedVersion = parsed.normalized
	if parsed.upstreamExtracted {
		verdict.ParseConfidence = "upstream_extracted"
	} else {
		verdict.ParseConfidence = "exact"
	}

	// 4. Evaluate ordered rules top-to-bottom
	for _, rule := range vr.Rules {
		if len(rule.PackageMatch) > 0 {
			matchedPkg := false
			for _, pm := range rule.PackageMatch {
				if strings.EqualFold(rawProdKey, pm) || strings.EqualFold(normProdKey, pm) {
					matchedPkg = true
					break
				}
			}
			if !matchedPkg {
				continue
			}
		}
		if len(rule.DistroMatch) > 0 {
			if distroKey == "" {
				continue
			}
			matchedDistro := false
			for _, dm := range rule.DistroMatch {
				if strings.EqualFold(distroKey, dm) {
					matchedDistro = true
					break
				}
			}
			if !matchedDistro {
				continue
			}
		}
		if rule.Min != "" {
			minP := parseTypedVersion(rule.Min, vr.Scheme, "")
			if !minP.valid || compareParsed(parsed, minP) < 0 {
				continue
			}
		}
		if rule.MaxExclusive != "" {
			maxP := parseTypedVersion(rule.MaxExclusive, vr.Scheme, "")
			if !maxP.valid || compareParsed(parsed, maxP) >= 0 {
				continue
			}
		}

		verdict.State = rule.State
		verdict.EvidenceState = rule.EvidenceState
		verdict.MatchedRuleID = rule.ID
		verdict.Label = rule.Label
		if len(rule.Algorithms) > 0 {
			verdict.Algorithms = append([]string(nil), rule.Algorithms...)
		}
		if rule.State == "possible_backport" || rule.State == "unknown" {
			verdict.CapabilityStatus = "unknown"
		} else {
			verdict.CapabilityStatus = "inferred"
		}
		if rule.Note != "" {
			verdict.Limitations = rule.Note
		}
		if rule.ArticleSlug != "" {
			if art, ok := idx.bySlug[strings.ToLower(rule.ArticleSlug)]; ok {
				verdict.MatrixSlug = art.Slug
				verdict.DocPath = art.DocPath
				verdict.EvidenceURL = art.Evidence.URL
				verdict.LastReviewed = art.Evidence.HumanVerifiedAt
			}
		}
		return verdict
	}

	verdict.State = "unknown"
	verdict.EvidenceState = "unknown"
	verdict.CapabilityStatus = "unknown"
	verdict.Label = "No Matching Version Rule"
	return verdict
}
