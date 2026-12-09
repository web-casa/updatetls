package chromeroots

import (
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"sync"
)

const (
	StoreVersion      = "chrome-root-store-v45"
	StoreSnapshotDate = "2026-12-09"
	StoreSourceURL    = "https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/root_store.textproto"
)

//go:embed chrome_root_store.pem
var rootStorePEM []byte

//go:embed constraints.json
var constraintsJSON []byte

// RootConstraint describes Chrome Root Store anchor constraints parsed from Chromium's root_store.textproto.
type RootConstraint struct {
	HasConstraints    bool    `json:"hasConstraints"`
	MaxSctNotAfterSec int64   `json:"maxSctNotAfterSec"`
	SctNotAfterSec    []int64 `json:"sctNotAfterSec,omitempty"`
	SctAllAfterSec    []int64 `json:"sctAllAfterSec,omitempty"`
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
// trust constraints (such as sct_not_after_sec cutoffs or version/DNS constraints) that Go's x509.Verify does not evaluate.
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
