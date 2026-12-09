package chromeroots

import (
	"crypto/x509"
	_ "embed"
	"encoding/pem"
	"sync"
)

const (
	StoreVersion      = "chrome-root-store-v45"
	StoreSnapshotDate = "2026-12-09"
	StoreSourceURL    = "https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/root_store.certs"
)

//go:embed chrome_root_store.pem
var rootStorePEM []byte

var (
	poolOnce  sync.Once
	rootPool  *x509.CertPool
	rootCount int
)

// Pool returns a cached x509.CertPool populated strictly from the embedded
// Chrome Root Store trust_anchors PEM snapshot (zero runtime network access).
func Pool() (*x509.CertPool, int) {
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
	})
	return rootPool, rootCount
}
