package chromeroots

import (
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
)

const (
	StoreVersion          = "chrome-root-store-v45"
	StoreSnapshotDate     = "2026-12-10"
	StoreSourceURL        = "https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/root_store.textproto"
	TargetChromeVersion27 = "164.0.0.0" // Chrome 164+ planned enforcement for March 15, 2027 P-256 CA distrust
)

//go:embed chrome_root_store.pem
var rootStorePEM []byte

//go:embed constraints.json
var constraintsJSON []byte

// ConstraintSet preserves a single Chromium root_store.proto ConstraintSet entry.
// Fields within a ConstraintSet combine with AND; multiple ConstraintSets on an anchor combine with OR.
type ConstraintSet struct {
	MinVersion          string   `json:"minVersion,omitempty"`
	MaxVersionExclusive string   `json:"maxVersionExclusive,omitempty"`
	SctNotAfterSec      *int64   `json:"sctNotAfterSec,omitempty"`
	SctAllAfterSec      *int64   `json:"sctAllAfterSec,omitempty"`
	HasUnknownFields    bool     `json:"hasUnknownFields"`
	UnknownFields       []string `json:"unknownFields,omitempty"`
}

// RootConstraint describes Chrome Root Store anchor constraints parsed from Chromium's root_store.textproto.
type RootConstraint struct {
	HasConstraints              bool            `json:"hasConstraints"`
	HasUnknownAnchorConstraints bool            `json:"hasUnknownAnchorConstraints,omitempty"`
	MaxSctNotAfterSec           int64           `json:"maxSctNotAfterSec"`
	SctNotAfterSec              []int64         `json:"sctNotAfterSec,omitempty"`
	SctAllAfterSec              []int64         `json:"sctAllAfterSec,omitempty"`
	ConstraintSets              []ConstraintSet `json:"constraintSets,omitempty"`
}

// ConstraintEvalResult captures three-valued evaluation of Chrome Root Store ConstraintSets
// at an explicit target Chrome version without conflating root constraints with CT Policy compliance.
type ConstraintEvalResult struct {
	Status                 string `json:"status"` // "satisfied" | "unsatisfied" | "unknown"
	EvaluatedChromeVersion string `json:"evaluatedChromeVersion"`
	MatchedSetIndex        int    `json:"matchedSetIndex,omitempty"`
	ActiveSctNotAfterSec   int64  `json:"activeSctNotAfterSec,omitempty"`
	Reason                 string `json:"reason"`
}

type constraintsDoc struct {
	VersionMajor           int                       `json:"versionMajor"`
	SnapshotDate           string                    `json:"snapshotDate"`
	TrustAnchorCount       int                       `json:"trustAnchorCount"`
	ConstrainedAnchorCount int                       `json:"constrainedAnchorCount"`
	Constraints            map[string]RootConstraint `json:"constraints"`
}

var (
	poolOnce       sync.Once
	rootPool       *x509.CertPool
	rootCount      int
	constraintsMap map[string]RootConstraint
)

func initStore() {
	poolOnce.Do(func() {
		p := x509.NewCertPool()
		rest := rootStorePEM
		count := 0
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
				p.AddCert(cert)
				count++
			}
		}
		rootPool = p
		rootCount = count

		var doc constraintsDoc
		if err := json.Unmarshal(constraintsJSON, &doc); err == nil && doc.Constraints != nil {
			constraintsMap = doc.Constraints
		} else {
			constraintsMap = map[string]RootConstraint{}
		}
	})
}

// Pool returns a cached x509.CertPool populated strictly from trust_anchors in Chromium's root_store.textproto.
func Pool() (*x509.CertPool, int) {
	initStore()
	return rootPool, rootCount
}

// ConstraintForCert checks whether the matched Chrome Root Store trust anchor carries Chrome-specific
// trust constraints (such as version-scoped sct_not_after_sec cutoffs).
func ConstraintForCert(cert *x509.Certificate) (RootConstraint, bool) {
	initStore()
	if cert == nil || len(cert.Raw) == 0 {
		return RootConstraint{}, false
	}
	sum := sha256.Sum256(cert.Raw)
	shaHex := hex.EncodeToString(sum[:])
	c, ok := constraintsMap[shaHex]
	return c, ok && c.HasConstraints
}

// ConstraintCount returns the number of constrained trust anchors loaded from constraints.json.
func ConstraintCount() int {
	initStore()
	return len(constraintsMap)
}

// CompareChromeVersions compares dotted Chrome version strings (e.g. "164.0.0.0" vs "153.0.8010.0")
// using Chromium base::Version semantics (missing trailing components compare as 0).
func CompareChromeVersions(a, b string) (int, error) {
	pa, err := parseChromeVersionParts(a)
	if err != nil {
		return 0, fmt.Errorf("invalid version %q: %w", a, err)
	}
	pb, err := parseChromeVersionParts(b)
	if err != nil {
		return 0, fmt.Errorf("invalid version %q: %w", b, err)
	}
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		var va, vb uint64
		if i < len(pa) {
			va = pa[i]
		}
		if i < len(pb) {
			vb = pb[i]
		}
		if va < vb {
			return -1, nil
		}
		if va > vb {
			return 1, nil
		}
	}
	return 0, nil
}

func parseChromeVersionParts(v string) ([]uint64, error) {
	s := strings.TrimSpace(v)
	if s == "" {
		return nil, fmt.Errorf("empty version")
	}
	raw := strings.Split(s, ".")
	if len(raw) > 8 {
		return nil, fmt.Errorf("too many components")
	}
	out := make([]uint64, len(raw))
	for i, part := range raw {
		if part == "" {
			return nil, fmt.Errorf("empty component")
		}
		num, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return nil, err
		}
		out[i] = num
	}
	return out, nil
}

// EvaluateRootConstraint evaluates a RootConstraint's ConstraintSets at chromeVersion using
// exact three-valued logic (OR across sets, AND within each set).
// evidenceComplete must be false whenever unexamined SCT sources (such as OCSP stapling) could
// provide an additional SCT that satisfies an sct_not_after_sec cutoff.
func EvaluateRootConstraint(rc RootConstraint, chromeVersion string, validSCTTimestampsMs []int64, evidenceComplete bool, snapshotStale bool) ConstraintEvalResult {
	res := ConstraintEvalResult{
		Status:                 "unknown",
		EvaluatedChromeVersion: chromeVersion,
	}
	if !rc.HasConstraints {
		res.Status = "satisfied"
		res.Reason = "Root anchor has no Chrome Root Store constraints."
		return res
	}
	if rc.HasUnknownAnchorConstraints || len(rc.ConstraintSets) == 0 {
		res.Reason = "Root anchor carries anchor-level constraints not evaluated by this verifier."
		return res
	}

	anyUnknown := false
	allUnsatisfied := true
	var activeCutoff int64

	for idx, cs := range rc.ConstraintSets {
		setStatus := "satisfied"
		// 1. Version predicates (deterministic AND)
		if cs.MinVersion != "" {
			cmp, err := CompareChromeVersions(chromeVersion, cs.MinVersion)
			if err != nil {
				setStatus = "unknown"
			} else if cmp < 0 {
				setStatus = "unsatisfied"
			}
		}
		if setStatus != "unsatisfied" && cs.MaxVersionExclusive != "" {
			cmp, err := CompareChromeVersions(chromeVersion, cs.MaxVersionExclusive)
			if err != nil {
				setStatus = "unknown"
			} else if cmp >= 0 {
				setStatus = "unsatisfied"
			}
		}
		if setStatus == "unsatisfied" {
			continue
		}

		// Record active SCT cutoff for sets that match the target Chrome version
		if cs.SctNotAfterSec != nil && *cs.SctNotAfterSec > activeCutoff {
			activeCutoff = *cs.SctNotAfterSec
		}

		// 2. Unknown fields inside an applicable set prevent definitive satisfaction
		if cs.HasUnknownFields {
			setStatus = "unknown"
		}

		// 3. sct_not_after_sec: requires AT LEAST ONE valid SCT with timestampMs <= cutoffSec*1000
		if setStatus != "unsatisfied" && cs.SctNotAfterSec != nil {
			cutoffSec := *cs.SctNotAfterSec
			if cutoffSec < 0 || cutoffSec > math.MaxInt64/1000 {
				setStatus = "unknown"
			} else if snapshotStale {
				setStatus = "unknown"
			} else {
				cutoffMs := cutoffSec * 1000
				foundBeforeOrAt := false
				for _, tsMs := range validSCTTimestampsMs {
					if tsMs <= cutoffMs {
						foundBeforeOrAt = true
						break
					}
				}
				if foundBeforeOrAt {
					// predicate satisfied
				} else if evidenceComplete && len(validSCTTimestampsMs) > 0 {
					setStatus = "unsatisfied"
				} else {
					// Missing OCSP SCTs or no verifiable SCTs cannot definitively prove rejection
					setStatus = "unknown"
				}
			}
		}

		// 4. sct_all_after_sec: requires >=1 valid SCT AND ALL valid SCTs strictly > cutoffSec*1000
		if setStatus != "unsatisfied" && cs.SctAllAfterSec != nil {
			cutoffSec := *cs.SctAllAfterSec
			if cutoffSec < 0 || cutoffSec > math.MaxInt64/1000 || snapshotStale {
				setStatus = "unknown"
			} else {
				cutoffMs := cutoffSec * 1000
				anyAtOrBefore := false
				for _, tsMs := range validSCTTimestampsMs {
					if tsMs <= cutoffMs {
						anyAtOrBefore = true
						break
					}
				}
				if anyAtOrBefore {
					setStatus = "unsatisfied"
				} else if len(validSCTTimestampsMs) == 0 || !evidenceComplete {
					setStatus = "unknown"
				}
			}
		}

		if setStatus == "satisfied" {
			res.Status = "satisfied"
			res.MatchedSetIndex = idx + 1
			res.ActiveSctNotAfterSec = activeCutoff
			res.Reason = fmt.Sprintf("ConstraintSet #%d satisfied for Chrome %s (verified RFC 6962 SCT predicate met; separate from full Chrome CT Policy).", idx+1, chromeVersion)
			return res
		}
		if setStatus == "unknown" {
			anyUnknown = true
			allUnsatisfied = false
		}
	}

	res.ActiveSctNotAfterSec = activeCutoff
	if allUnsatisfied && !anyUnknown {
		res.Status = "unsatisfied"
		res.Reason = fmt.Sprintf("All %d ConstraintSet(s) for Chrome %s evaluated unsatisfied.", len(rc.ConstraintSets), chromeVersion)
		return res
	}
	res.Status = "unknown"
	if snapshotStale {
		res.Reason = fmt.Sprintf("Embedded CT log list snapshot is older than 70 days; cannot definitively evaluate Chrome %s root SCT constraint.", chromeVersion)
	} else if len(validSCTTimestampsMs) == 0 {
		res.Reason = fmt.Sprintf("No cryptographically verifiable Chrome CT log SCTs were observed (or OCSP-stapled SCTs were not inspected); Chrome %s root constraint remains unknown.", chromeVersion)
	} else {
		res.Reason = fmt.Sprintf("Observed verifiable SCT(s) did not satisfy the Chrome %s sct_not_after_sec cutoff, and unexamined sources (e.g. OCSP stapled SCTs) prevent a definitive rejection claim.", chromeVersion)
	}
	return res
}
