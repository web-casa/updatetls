package host

import (
	"bytes"
	"debug/buildinfo"
	"debug/pe"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var peOpenSSLVerRE = regexp.MustCompile(`OpenSSL\s+([0-9]+)\.([0-9]+)\.([0-9]+[a-z]?)`)

func extractStaticOpenSSLVersion(data []byte) string {
	// Require an OpenSSL C implementation marker to avoid matching docs/logs in unrelated binaries.
	hasImpl := bytes.Contains(data, []byte("OPENSSL_ia32cap")) ||
		bytes.Contains(data, []byte("ossl_prov_")) ||
		bytes.Contains(data, []byte("SSL_CTX_new")) ||
		bytes.Contains(data, []byte("ssl3_get_record")) ||
		bytes.Contains(data, []byte("X509_VERIFY_PARAM")) ||
		bytes.Contains(data, []byte("TLS_AES_128_GCM_SHA256"))
	if !hasImpl {
		return ""
	}
	matches := peOpenSSLVerRE.FindAllSubmatch(data, 16)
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
	return bestVer
}

func parseLeadingDigits(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			break
		}
		n = n*10 + int(s[i]-'0')
	}
	return n
}

const (
	peMaxFilesGlobal     = 64
	peMaxSingleFileBytes = 128 << 20 // 128 MiB max single PE file size (covers node.exe / electron)
	peMaxRdataScanBytes  = 16 << 20  // 16 MiB max .rdata scan per PE
	peMaxTotalReadBytes  = 64 << 20  // 64 MiB global read budget across all PE scans
	peMaxSections        = 64
)

// PEBudget bounds total disk I/O across all Windows PE static inspections (Codex P1-11).
type PEBudget struct {
	FilesScanned int
	BytesRead    int64
	Exhausted    bool
}

// PEScanResult holds static cryptographic clues extracted from a local Windows PE binary.
// All fields represent static binary clues only — never proof of live runtime negotiation.
type PEScanResult struct {
	GoVersion    string   `json:"goVersion,omitempty"`
	ImportedDLLs []string `json:"importedDlls,omitempty"`
	CryptoHints  []string `json:"cryptoHints,omitempty"`
	StaticError  string   `json:"staticError,omitempty"`
}

// IsSafeLocalPEPath rejects UNC network shares, Windows device namespaces, and empty paths.
func IsSafeLocalPEPath(p string) bool {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return false
	}
	// Reject UNC (\\server\share), device namespace (\\.\, \\?\), or forward-slash UNC (//server/share)
	if strings.HasPrefix(trimmed, `\\`) || strings.HasPrefix(trimmed, `//`) {
		return false
	}
	return true
}

// ScanPEBinary safely inspects a local regular PE file (.exe or .dll) under strict resource budgets.
func ScanPEBinary(path string, budget *PEBudget) PEScanResult {
	var res PEScanResult
	if !IsSafeLocalPEPath(path) {
		res.StaticError = "rejected non-local or device path"
		return res
	}
	if budget != nil {
		if budget.FilesScanned >= peMaxFilesGlobal || budget.BytesRead >= peMaxTotalReadBytes {
			budget.Exhausted = true
			res.StaticError = "pe_scan_budget_exhausted"
			return res
		}
		budget.FilesScanned++
	}

	fi, err := os.Lstat(path)
	if err != nil {
		res.StaticError = fmt.Sprintf("stat failed: %v", err)
		return res
	}
	// Reject symlinks / reparse points / directories / non-regular files.
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		res.StaticError = "rejected non-regular file or symlink/reparse point"
		return res
	}
	if fi.Size() <= 0 || fi.Size() > peMaxSingleFileBytes {
		res.StaticError = fmt.Sprintf("skipped file size %d outside safe bounds", fi.Size())
		return res
	}

	// Open ONCE and reuse the same *os.File handle for fstat, buildinfo.Read, and pe.NewFile (zero TOCTOU).
	f, err := os.Open(path)
	if err != nil {
		res.StaticError = fmt.Sprintf("open failed: %v", err)
		return res
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > peMaxSingleFileBytes {
		res.StaticError = "rejected file changed or outside safe bounds on open"
		return res
	}

	// 1. Check Go toolchain metadata via stdlib debug/buildinfo on the opened descriptor.
	if bi, err := buildinfo.Read(f); err == nil && bi != nil && bi.GoVersion != "" {
		res.GoVersion = bi.GoVersion
	}

	// 2. Parse PE headers, imported DLLs, and bounded .rdata static crypto hints on the same descriptor.
	pf, err := pe.NewFile(f)
	if err != nil {
		// Not a valid PE or corrupt PE — fail closed without panicking.
		res.StaticError = "invalid_pe"
		return res
	}
	defer pf.Close()

	if libs, err := pf.ImportedLibraries(); err == nil {
		seen := map[string]bool{}
		for _, lib := range libs {
			low := strings.ToLower(strings.TrimSpace(lib))
			if low == "" || seen[low] {
				continue
			}
			if isCryptoRelevantDLL(low) {
				seen[low] = true
				res.ImportedDLLs = append(res.ImportedDLLs, lib)
			}
		}
	}

	if len(pf.Sections) > peMaxSections {
		res.StaticError = "too_many_pe_sections"
		return res
	}

	seenHints := map[string]bool{}
	addHint := func(h string) {
		if h != "" && !seenHints[h] {
			seenHints[h] = true
			res.CryptoHints = append(res.CryptoHints, h)
		}
	}

	for _, sec := range pf.Sections {
		if sec == nil {
			continue
		}
		name := strings.ToLower(strings.TrimRight(sec.Name, "\x00"))
		if name != ".rdata" && name != ".rodata" && name != ".data" {
			continue
		}
		toRead := int64(sec.Size)
		if toRead <= 0 {
			continue
		}
		if toRead > peMaxRdataScanBytes {
			toRead = peMaxRdataScanBytes
		}
		if budget != nil {
			rem := peMaxTotalReadBytes - budget.BytesRead
			if rem <= 0 {
				budget.Exhausted = true
				break
			}
			if toRead > rem {
				toRead = rem
			}
		}
		sr := io.LimitReader(sec.Open(), toRead)
		data, rErr := io.ReadAll(sr)
		if budget != nil {
			budget.BytesRead += int64(len(data))
		}
		if rErr != nil || len(data) == 0 {
			continue
		}

		if res.GoVersion == "" {
			if ver := extractStaticOpenSSLVersion(data); ver != "" {
				addHint("static_openssl:" + ver)
			}
			if bytes.Contains(data, []byte("BoringSSL")) && bytes.Contains(data, []byte("SSL_CTX_new")) {
				if bytes.Contains(data, []byte("X25519MLKEM768")) {
					addHint("hint:boringssl-with-mlkem (static PE .rdata markers)")
				} else {
					addHint("static_boringssl")
				}
			}
			if (bytes.Contains(data, []byte("AWS-LC")) || bytes.Contains(data, []byte("aws-lc"))) &&
				(bytes.Contains(data, []byte("SSL_CTX_new")) || bytes.Contains(data, []byte("X25519MLKEM768"))) {
				if bytes.Contains(data, []byte("X25519MLKEM768")) {
					addHint("hint:aws-lc-with-mlkem (static PE .rdata markers)")
				} else {
					addHint("static_aws_lc")
				}
			}
			if bytes.Contains(data, []byte("rustls")) {
				if bytes.Contains(data, []byte("aws_lc_rs")) || bytes.Contains(data, []byte("X25519MLKEM768")) {
					addHint("hint:rustls-aws-lc-rs (static PE .rdata markers)")
				} else {
					addHint("static_rustls")
				}
			}
		}
	}

	// Clean base name hints from imported DLLs
	for _, dll := range res.ImportedDLLs {
		low := strings.ToLower(filepath.Base(dll))
		switch {
		case strings.Contains(low, "schannel"):
			addHint("imports_schannel")
		case strings.Contains(low, "libcrypto-3") || strings.Contains(low, "libssl-3"):
			addHint("imports_openssl3_dll")
		case strings.Contains(low, "libcrypto-1_1") || strings.Contains(low, "libssl-1_1") || strings.Contains(low, "ssleay32"):
			addHint("imports_legacy_openssl_dll")
		}
	}

	return res
}

func isCryptoRelevantDLL(lowerName string) bool {
	for _, needle := range []string{
		"schannel",
		"bcrypt",
		"ncrypt",
		"crypt32",
		"libssl",
		"libcrypto",
		"ssleay",
		"libeay",
		"wolfssl",
		"gnutls",
		"nss3",
		"aws-lc",
	} {
		if strings.Contains(lowerName, needle) {
			return true
		}
	}
	return false
}
