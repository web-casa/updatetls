//go:build !tongsuo

package tlcp

import (
	"context"
	"fmt"
	"net"
	"strconv"
)

// TongsuoCGOEnabled reports whether this binary was compiled with `-tags tongsuo` (CGO_ENABLED=1 + libtongsuo).
func TongsuoCGOEnabled() bool {
	return false
}

// TongsuoLibraryVersion returns the linked Tongsuo library version string (empty in pure-Go builds).
func TongsuoLibraryVersion() string {
	return ""
}

// ProbeTLCP performs a GB/T 38636 TLCP 1.1 check. In default CGO_ENABLED=0 static builds,
// it runs the zero-dependency pure-Go TLCP 1.1 (0x0101) ClientHello/ServerHello wire probe.
func ProbeTLCP(ctx context.Context, dialHost, serverName string, port int) TLCPObservation {
	return ProbeWithOptions(ctx, ProbeOptions{
		DialHost:   dialHost,
		ServerName: serverName,
		Port:       port,
		Mode:       ModeTLCP,
	})
}

// ProbeWithOptions runs the requested GM/T probe mode in pure-Go builds.
// ModeTLCP runs the read-only wire probe; ModeRFC8998 and ModeSM2PQC honestly report
// "adapter_required" because full SM2/SM4/SM3 and curveSM2MLKEM768 handshakes require CGO/Tongsuo 8.5.0.
func ProbeWithOptions(ctx context.Context, opts ProbeOptions) TLCPObservation {
	mode, ok := NormalizeMode(opts.Mode)
	if !ok {
		return TLCPObservation{
			Schema:      "updatetls.tlcp.v1",
			Mode:        opts.Mode,
			AdapterMode: "wire-probe-pure-go",
			Status:      "probe_failed",
			Error:       fmt.Sprintf("unsupported GM/T probe mode %q (allowed: tlcp, rfc8998, sm2-pqc)", opts.Mode),
			Summary:     "Invalid GM/T probe mode.",
		}
	}
	if opts.CAFile != "" && len(opts.CAPEM) == 0 {
		if _, err := LoadCABundle(opts.CAFile); err != nil {
			return TLCPObservation{
				Schema:      "updatetls.tlcp.v1",
				Mode:        mode,
				AdapterMode: "wire-probe-pure-go",
				Status:      "probe_failed",
				Error:       err.Error(),
				Summary:     "Supplied CA bundle failed validation.",
			}
		}
	}
	if mode == ModeTLCP {
		// Pure-Go wire probe cannot verify SM2 certificates or KeyUsage; fail closed on strict mode (Codex P1-2)
		if opts.StrictVerify {
			dialHost := opts.DialHost
			if opts.PinnedIP.IsValid() {
				dialHost = opts.PinnedIP.String()
			}
			_, verifyName, _ := ResolveSNIAndVerify(opts)
			addr := net.JoinHostPort(dialHost, strconv.Itoa(opts.Port))
			return TLCPObservation{
				Schema:       "updatetls.tlcp.v1",
				Mode:         mode,
				Target:       addr,
				Host:         verifyName,
				Port:         opts.Port,
				AdapterMode:  "wire-probe-pure-go",
				StrictVerify: true,
				Status:       "adapter_required",
				Summary: fmt.Sprintf(
					"Strict TLCP certificate verification on %s requires the optional CGO/Tongsuo 8.5.0 build (`scripts/build-tongsuo.sh` or `Dockerfile.tongsuo`); pure-Go wire-probe does not verify SM2 certificates.",
					addr,
				),
			}
		}
		return ProbeTLCPWireWithOptions(ctx, opts)
	}

	dialHost := opts.DialHost
	if opts.PinnedIP.IsValid() {
		dialHost = opts.PinnedIP.String()
	}
	_, verifyName, _ := ResolveSNIAndVerify(opts)
	addr := net.JoinHostPort(dialHost, strconv.Itoa(opts.Port))
	return TLCPObservation{
		Schema:       "updatetls.tlcp.v1",
		Mode:         mode,
		Target:       addr,
		Host:         verifyName,
		Port:         opts.Port,
		AdapterMode:  "wire-probe-pure-go",
		StrictVerify: opts.StrictVerify,
		Status:       "adapter_required",
		Summary: fmt.Sprintf(
			"Mode %q on %s requires the optional CGO/Tongsuo 8.5.0 build (`scripts/build-tongsuo.sh` or `Dockerfile.tongsuo`). Default pure-Go static binaries intentionally omit C crypto libraries.",
			mode, addr,
		),
	}
}

// ProbeAllModes executes all three GM/T & hybrid PQC tracks sequentially under the shared context deadline.
func ProbeAllModes(ctx context.Context, opts ProbeOptions) GMProbeBundle {
	dialHost := opts.DialHost
	if opts.PinnedIP.IsValid() {
		dialHost = opts.PinnedIP.String()
	}
	_, verifyName, _ := ResolveSNIAndVerify(opts)
	bundle := GMProbeBundle{
		Schema:       "updatetls.gm-bundle.v1",
		Target:       net.JoinHostPort(dialHost, strconv.Itoa(opts.Port)),
		Host:         verifyName,
		Port:         opts.Port,
		AdapterMode:  "wire-probe-pure-go",
		StrictVerify: opts.StrictVerify,
	}
	o1 := opts
	o1.Mode = ModeTLCP
	r1 := ProbeWithOptions(ctx, o1)
	bundle.TLCP = &r1

	o2 := opts
	o2.Mode = ModeRFC8998
	r2 := ProbeWithOptions(ctx, o2)
	bundle.RFC8998 = &r2

	o3 := opts
	o3.Mode = ModeSM2PQC
	r3 := ProbeWithOptions(ctx, o3)
	bundle.SM2PQC = &r3
	return bundle
}
