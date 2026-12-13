package host

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
)

var elfStaticOpenSSLVerRe = regexp.MustCompile(`OpenSSL (\d+)\.(\d+)\.(\d+[a-z]?)(?:-[A-Za-z0-9._]+)? +\d{1,2} [A-Z][a-z]{2} \d{4}`)

const (
	MaxELFFileBytes   = 128 * 1024 * 1024 // 128 MiB hard bound
	MaxRodataScanSize = 24 * 1024 * 1024  // 24 MiB per section cap (covers large runtimes like Node.js 24 where OpenSSL 3.5 .rodata sits around ~13 MiB)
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

	// Conservative multi-marker hints on .rodata (and .data.rel.ro fallback for static OpenSSL banners)
	var roBuf []byte
	if ro := ef.Section(".rodata"); ro != nil && ro.Size > 0 {
		readLimit := ro.Size
		if readLimit > MaxRodataScanSize {
			readLimit = MaxRodataScanSize
		}
		buf := make([]byte, readLimit)
		n, _ := io.ReadFull(ro.Open(), buf)
		roBuf = buf[:n]

		officialOpenSSL3 := res.GoVersion == "" && hasOfficialOpenSSL3Markers(roBuf)
		if hasAllMarkers(roBuf, "AWS-LC", "X25519MLKEM768") {
			res.CryptoHints = append(res.CryptoHints, "hint:aws-lc-with-mlkem (static .rodata markers)")
		} else if !officialOpenSSL3 && hasAllMarkers(roBuf, "BoringSSL", "X25519MLKEM768") {
			res.CryptoHints = append(res.CryptoHints, "hint:boringssl-with-mlkem (static .rodata markers)")
		} else if !officialOpenSSL3 && hasAllMarkers(roBuf, "BoringSSL", "SSL_CTX_new") {
			res.CryptoHints = append(res.CryptoHints, "hint:boringssl-bundled (static .rodata markers)")
		}
		if hasAllMarkers(roBuf, "rustls", "aws_lc_rs") {
			res.CryptoHints = append(res.CryptoHints, "hint:rustls-aws-lc-rs (static .rodata markers)")
		} else if hasAllMarkers(roBuf, "rustls", "ring::") {
			res.CryptoHints = append(res.CryptoHints, "hint:rustls-ring (static .rodata markers)")
		}
		if hasAllMarkers(roBuf, "Tongsuo", "curveSM2MLKEM768") {
			res.CryptoHints = append(res.CryptoHints, "hint:tongsuo-with-sm2-mlkem (static .rodata markers)")
		} else if hasAllMarkers(roBuf, "Tongsuo", "NTLS_client_method") {
			res.CryptoHints = append(res.CryptoHints, "hint:tongsuo-ntls (static .rodata markers)")
		}
		if hasAllMarkers(roBuf, "GmSSL", "sm2_sign") {
			res.CryptoHints = append(res.CryptoHints, "hint:gmssl-bundled (static .rodata markers)")
		}
		if hasAllMarkers(roBuf, "openHiTLS", "HITLS_") {
			res.CryptoHints = append(res.CryptoHints, "hint:openhitls-bundled (static .rodata markers)")
		}
		foundStaticOpenSSL := false
		if staticHint := detectStaticOpenSSLHint(roBuf, res.DTNeeded, res.GoVersion); staticHint != "" {
			res.CryptoHints = append(res.CryptoHints, staticHint)
			foundStaticOpenSSL = true
		}
		if !foundStaticOpenSSL {
			if relRo := ef.Section(".data.rel.ro"); relRo != nil && relRo.Size > 0 {
				readLimit := relRo.Size
				if readLimit > MaxRodataScanSize {
					readLimit = MaxRodataScanSize
				}
				buf := make([]byte, readLimit)
				n, _ := io.ReadFull(relRo.Open(), buf)
				if staticHint := detectStaticOpenSSLHint(buf[:n], res.DTNeeded, res.GoVersion); staticHint != "" {
					res.CryptoHints = append(res.CryptoHints, staticHint)
				}
			}
		}
	} else if relRo := ef.Section(".data.rel.ro"); relRo != nil && relRo.Size > 0 {
		readLimit := relRo.Size
		if readLimit > MaxRodataScanSize {
			readLimit = MaxRodataScanSize
		}
		buf := make([]byte, readLimit)
		n, _ := io.ReadFull(relRo.Open(), buf)
		if staticHint := detectStaticOpenSSLHint(buf[:n], res.DTNeeded, res.GoVersion); staticHint != "" {
			res.CryptoHints = append(res.CryptoHints, staticHint)
		}
	}

	return res, nil
}

// detectStaticOpenSSLHint identifies C/C++ binaries compiled statically against OpenSSL (such as
// `nginx --with-openssl=/usr/local/src/openssl-3.5.x` on AlmaLinux 8 / Debian 12 / Ubuntu 24.04)
// where DT_NEEDED contains no dynamic libssl.so dependency.
func detectStaticOpenSSLHint(rodata []byte, dtNeeded []string, goVersion string) string {
	// Pure Go binaries use crypto/tls (attributed via buildinfo) and may embed OpenSSL version
	// strings inside help text or embedded documentation catalogs (Pi P1-1 / P2-4).
	if goVersion != "" {
		return ""
	}
	for _, lib := range dtNeeded {
		if strings.Contains(strings.ToLower(lib), "libssl") {
			// Dynamic libssl linkage is attributed from runtime /proc/<pid>/maps instead of compile-time banners.
			return ""
		}
	}
	// Only suppress when a known fork's implementation signature is present (avoids false suppression
	// when a fork name appears merely in a help/config string — Pi P2-3).
	// Node.js 24 embeds official OpenSSL 3.5 (ossl_prov_ + OpenSSL 3.x banner) while also containing
	// incidental "BoringSSL" strings in bundled JS/C++ deps; official OpenSSL 3.x provider markers
	// take precedence over BoringSSL suppression.
	officialOpenSSL3 := hasOfficialOpenSSL3Markers(rodata)
	if (!officialOpenSSL3 && hasAllMarkers(rodata, "BoringSSL", "SSL_CTX_new")) ||
		hasAllMarkers(rodata, "AWS-LC", "SSL_CTX_new") ||
		hasAllMarkers(rodata, "AWS-LC", "X25519MLKEM768") ||
		hasAllMarkers(rodata, "LibreSSL", "SSL_CTX_new") ||
		hasAllMarkers(rodata, "Tongsuo", "NTLS_client_method") ||
		hasAllMarkers(rodata, "Tongsuo", "curveSM2MLKEM768") ||
		hasAllMarkers(rodata, "BabaSSL", "SSL_CTX_new") {
		return ""
	}
	// Require BOTH an OpenSSL C implementation marker AND a TLS cipher marker to avoid matching
	// non-OpenSSL binaries that merely embed an OpenSSL version string in docs/logs (Pi P2-4).
	hasOpenSSLImpl := bytes.Contains(rodata, []byte("OPENSSL_ia32cap")) ||
		bytes.Contains(rodata, []byte("ossl_prov_")) ||
		bytes.Contains(rodata, []byte("SSL_CTX_new")) ||
		bytes.Contains(rodata, []byte("ssl3_get_record")) ||
		bytes.Contains(rodata, []byte("X509_VERIFY_PARAM"))
	hasTLSCipher := bytes.Contains(rodata, []byte("TLS_AES_128_GCM_SHA256")) ||
		bytes.Contains(rodata, []byte("ECDHE-RSA-AES128-GCM-SHA256"))
	if !hasOpenSSLImpl || !hasTLSCipher {
		return ""
	}
	matches := elfStaticOpenSSLVerRe.FindAllSubmatch(rodata, 16)
	if len(matches) == 0 {
		return ""
	}
	bestMaj, bestMin, bestPatch := -1, -1, -1
	bestVer := ""
	for _, m := range matches {
		if len(m) < 4 {
			continue
		}
		maj, err1 := strconv.Atoi(string(m[1]))
		min, err2 := strconv.Atoi(string(m[2]))
		patchNum := parseLeadingDigits(string(m[3]))
		if err1 != nil || err2 != nil {
			continue
		}
		if maj > bestMaj || (maj == bestMaj && min > bestMin) || (maj == bestMaj && min == bestMin && patchNum > bestPatch) {
			bestMaj, bestMin, bestPatch = maj, min, patchNum
			bestVer = fmt.Sprintf("%s.%s.%s", m[1], m[2], m[3])
		}
	}
	if bestVer == "" {
		return ""
	}
	// Strictly derive ML-KEM capability from parsed OpenSSL version >= 3.5.0 (never short-circuiting
	// an older OpenSSL 1.1.1/3.0 binary if "X25519MLKEM768" appears elsewhere in .rodata — Pi P1-1).
	if bestMaj > 3 || (bestMaj == 3 && bestMin >= 5) {
		return fmt.Sprintf("hint:openssl-static-with-mlkem:%s (static .rodata markers)", bestVer)
	}
	return fmt.Sprintf("hint:openssl-static-pre35:%s (static .rodata markers)", bestVer)
}

func hasOfficialOpenSSL3Markers(rodata []byte) bool {
	if !bytes.Contains(rodata, []byte("ossl_prov_")) {
		return false
	}
	for _, m := range elfStaticOpenSSLVerRe.FindAllSubmatch(rodata, 16) {
		if len(m) >= 4 {
			if maj, err := strconv.Atoi(string(m[1])); err == nil && maj >= 3 {
				return true
			}
		}
	}
	return false
}

func hasAllMarkers(data []byte, markers ...string) bool {
	for _, m := range markers {
		if !bytes.Contains(data, []byte(m)) {
			return false
		}
	}
	return true
}
