package host

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	MaxELFFileBytes   = 128 * 1024 * 1024 // 128 MiB hard bound
	MaxRodataScanSize = 8 * 1024 * 1024   // 8 MiB per section cap for conservative marker hints
	MaxELFSections    = 256
)

// ELFInspectResult contains bounded, read-only metadata extracted from an executable binary.
type ELFInspectResult struct {
	GoVersion   string   `json:"goVersion,omitempty"`
	DTNeeded    []string `json:"dtNeeded,omitempty"`
	CryptoHints []string `json:"cryptoHints,omitempty"`
}

// InspectExecutable safely opens an executable (such as /proc/<pid>/exe or /usr/bin/caddy),
// enforces file-size bounds, extracts Go debug/buildinfo and ELF DT_NEEDED dependencies,
// and applies conservative multi-marker hints for bundled crypto stacks (never asserting
// runtime negotiation from static binary markers alone).
func InspectExecutable(path string) (*ELFInspectResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("executable target is not a regular file")
	}
	if st.Size() <= 0 || st.Size() > MaxELFFileBytes {
		return nil, fmt.Errorf("executable size %d exceeds inspection bound (%d bytes)", st.Size(), MaxELFFileBytes)
	}

	res := &ELFInspectResult{}

	// 1. Go embedded buildinfo (reliable toolchain version metadata when present)
	if bi, err := buildinfo.Read(f); err == nil && bi != nil && bi.GoVersion != "" {
		res.GoVersion = bi.GoVersion
	}

	// 2. ELF DT_NEEDED + conservative multi-marker .rodata hints
	ef, err := elf.NewFile(f)
	if err != nil {
		// Non-ELF (e.g. script or other format); return whatever buildinfo found
		return res, nil
	}
	if len(ef.Sections) > MaxELFSections {
		return res, nil
	}

	if libs, err := ef.ImportedLibraries(); err == nil {
		for _, lib := range libs {
			low := strings.ToLower(lib)
			if strings.Contains(low, "ssl") || strings.Contains(low, "crypto") ||
				strings.Contains(low, "gnutls") || strings.Contains(low, "nss") ||
				strings.Contains(low, "wolfssl") || strings.Contains(low, "tongsuo") ||
				strings.Contains(low, "gmssl") || strings.Contains(low, "hitls") {
				res.DTNeeded = append(res.DTNeeded, lib)
			}
		}
	}

	// Conservative multi-marker hints on .rodata (requires >= 2 distinct markers per stack to reduce false positives)
	if ro := ef.Section(".rodata"); ro != nil && ro.Size > 0 {
		readLimit := ro.Size
		if readLimit > MaxRodataScanSize {
			readLimit = MaxRodataScanSize
		}
		buf := make([]byte, readLimit)
		n, _ := io.ReadFull(ro.Open(), buf)
		buf = buf[:n]

		if hasAllMarkers(buf, "AWS-LC", "X25519MLKEM768") {
			res.CryptoHints = append(res.CryptoHints, "hint:aws-lc-with-mlkem (static .rodata markers)")
		} else if hasAllMarkers(buf, "BoringSSL", "X25519MLKEM768") {
			res.CryptoHints = append(res.CryptoHints, "hint:boringssl-with-mlkem (static .rodata markers)")
		} else if hasAllMarkers(buf, "BoringSSL", "SSL_CTX_new") {
			res.CryptoHints = append(res.CryptoHints, "hint:boringssl-bundled (static .rodata markers)")
		}
		if hasAllMarkers(buf, "rustls", "aws_lc_rs") {
			res.CryptoHints = append(res.CryptoHints, "hint:rustls-aws-lc-rs (static .rodata markers)")
		} else if hasAllMarkers(buf, "rustls", "ring::") {
			res.CryptoHints = append(res.CryptoHints, "hint:rustls-ring (static .rodata markers)")
		}
		if hasAllMarkers(buf, "Tongsuo", "curveSM2MLKEM768") {
			res.CryptoHints = append(res.CryptoHints, "hint:tongsuo-with-sm2-mlkem (static .rodata markers)")
		} else if hasAllMarkers(buf, "Tongsuo", "NTLS_client_method") {
			res.CryptoHints = append(res.CryptoHints, "hint:tongsuo-ntls (static .rodata markers)")
		}
		if hasAllMarkers(buf, "GmSSL", "sm2_sign") {
			res.CryptoHints = append(res.CryptoHints, "hint:gmssl-bundled (static .rodata markers)")
		}
		if hasAllMarkers(buf, "openHiTLS", "HITLS_") {
			res.CryptoHints = append(res.CryptoHints, "hint:openhitls-bundled (static .rodata markers)")
		}
	}

	return res, nil
}

func hasAllMarkers(data []byte, markers ...string) bool {
	for _, m := range markers {
		if !bytes.Contains(data, []byte(m)) {
			return false
		}
	}
	return true
}
