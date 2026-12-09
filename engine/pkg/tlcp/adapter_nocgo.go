//go:build !tongsuo

package tlcp

import "context"

// TongsuoCGOEnabled reports whether this binary was compiled with `-tags tongsuo` (CGO_ENABLED=1 + libtongsuo).
func TongsuoCGOEnabled() bool {
	return false
}

// ProbeTLCP performs a GB/T 38636 TLCP 1.1 check. In default CGO_ENABLED=0 static builds,
// it uses the zero-dependency pure-Go wire probe (ServerHello + dual-cert count).
// Rebuild via scripts/build-tongsuo.sh for full CGO/Tongsuo NTLS cryptographic handshake verification.
func ProbeTLCP(ctx context.Context, dialHost, serverName string, port int) TLCPObservation {
	return ProbeTLCPWire(ctx, dialHost, serverName, port)
}
