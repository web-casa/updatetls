package host

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const maxProcCryptoBytes = 2 * 1024 * 1024

// KernelCryptoObservation records strictly observed Linux /proc/crypto algorithm registrations.
// It does NOT assert process-level TLS usage, FIPS 140-3 module validation, CNSA 2.0 compliance,
// or accredited GM/T commercial cryptography product certification (Codex P0-1 & P1-9).
type KernelCryptoObservation struct {
	Provenance      string   `json:"provenance"` // "host_proc" | "host_root_bind" | "unavailable"
	AES256Status    string   `json:"aes256Status"` // "available" | "not_observed" | "unknown"
	AES256Drivers   []string `json:"aes256Drivers,omitempty"`
	SHA384Drivers   []string `json:"sha384Drivers,omitempty"`
	SHA512Drivers   []string `json:"sha512Drivers,omitempty"`
	GMKernelStatus  string   `json:"gmKernelStatus,omitempty"` // "available" | "partial" | "not_observed" | "unknown"
	SM2Drivers      []string `json:"sm2Drivers,omitempty"`
	SM3Drivers      []string `json:"sm3Drivers,omitempty"`
	SM4Drivers      []string `json:"sm4Drivers,omitempty"`
	ZUCDrivers      []string `json:"zucDrivers,omitempty"`
	SM4HWAccel      []string `json:"sm4HwAccel,omitempty"`
	BlocksParsed    int      `json:"blocksParsed"`
	FailedSelftest  int      `json:"failedSelftest,omitempty"`
	SelftestUnknown int      `json:"selftestUnknown,omitempty"`
	Truncated       bool     `json:"truncated,omitempty"`
}

// InspectKernelCrypto reads /proc/crypto via os.OpenRoot (up to 2 MiB with limit+1 truncation check)
// and extracts verified passed, non-internal AES-256, SHA-384, SHA-512, and GM/T (SM2/SM3/SM4/ZUC) drivers.
func InspectKernelCrypto(hostRootDir string) *KernelCryptoObservation {
	rootPath := "/"
	prov := "host_proc"
	if strings.TrimSpace(hostRootDir) != "" {
		rootPath = filepath.Clean(hostRootDir)
		prov = "host_root_bind"
	}
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return &KernelCryptoObservation{Provenance: "unavailable", AES256Status: "unknown", GMKernelStatus: "unknown"}
	}
	defer root.Close()

	text, ok, _ := readConfinedRootFile(root, "/proc/crypto", maxProcCryptoBytes+1)
	if !ok {
		return &KernelCryptoObservation{Provenance: "unavailable", AES256Status: "unknown", GMKernelStatus: "unknown"}
	}
	truncated := int64(len(text)) > maxProcCryptoBytes
	if truncated {
		text = text[:maxProcCryptoBytes]
	}
	obs := ParseProcCrypto(text, prov)
	obs.Truncated = truncated
	if truncated && obs.GMKernelStatus == "not_observed" {
		obs.GMKernelStatus = "unknown"
	}
	if truncated && obs.AES256Status == "not_observed" {
		obs.AES256Status = "unknown"
	}
	return obs
}

// ParseProcCrypto parses Linux /proc/crypto stanzas enforcing selftest=="passed", internal!="yes",
// exact min_keysize <= 32 <= max_keysize bounds for AES-256, and exact GM/T algorithm matching.
func ParseProcCrypto(text, provenance string) *KernelCryptoObservation {
	obs := &KernelCryptoObservation{
		Provenance:     provenance,
		AES256Status:   "not_observed",
		GMKernelStatus: "not_observed",
	}
	aesSet := make(map[string]bool)
	sha384Set := make(map[string]bool)
	sha512Set := make(map[string]bool)
	sm2Set := make(map[string]bool)
	sm3Set := make(map[string]bool)
	sm4Set := make(map[string]bool)
	zucSet := make(map[string]bool)
	sm4HWSet := make(map[string]bool)

	flush := func(b map[string]string) {
		if len(b) == 0 {
			return
		}
		obs.BlocksParsed++
		selftest := strings.ToLower(strings.TrimSpace(b["selftest"]))
		if selftest != "passed" {
			if selftest == "unknown" || selftest == "" {
				obs.SelftestUnknown++
			} else {
				obs.FailedSelftest++
			}
			return
		}
		if strings.EqualFold(strings.TrimSpace(b["internal"]), "yes") {
			return
		}
		name := strings.ToLower(strings.TrimSpace(b["name"]))
		driver := strings.TrimSpace(b["driver"])
		if name == "" || driver == "" {
			return
		}

		if name == "aes" || strings.Contains(name, "(aes)") {
			minK, err1 := strconv.Atoi(strings.TrimSpace(b["min keysize"]))
			maxK, err2 := strconv.Atoi(strings.TrimSpace(b["max keysize"]))
			if err1 == nil && err2 == nil && minK <= 32 && maxK >= 32 {
				aesSet[driver] = true
			}
		}
		if name == "sha384" {
			sha384Set[driver] = true
		}
		if name == "sha512" {
			sha512Set[driver] = true
		}

		// Exact GM/T kernel algorithm matching (Codex P1-9: exact alg or kernel template wrapping)
		if matchesKernelAlg(name, "sm2") {
			sm2Set[driver] = true
		}
		if matchesKernelAlg(name, "sm3") {
			sm3Set[driver] = true
		}
		if matchesKernelAlg(name, "sm4") {
			sm4Set[driver] = true
			if isKnownSM4HWAccelDriver(driver) {
				sm4HWSet[driver] = true
			}
		}
		if matchesKernelAlg(name, "zuc") || name == "eea3" || name == "eia3" {
			zucSet[driver] = true
		}
	}

	cur := make(map[string]string)
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			flush(cur)
			cur = make(map[string]string)
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:idx]))
		v := strings.TrimSpace(line[idx+1:])
		cur[k] = v
	}
	flush(cur)

	obs.AES256Drivers = sortedLimitedKeys(aesSet, 8)
	obs.SHA384Drivers = sortedLimitedKeys(sha384Set, 8)
	obs.SHA512Drivers = sortedLimitedKeys(sha512Set, 8)
	obs.SM2Drivers = sortedLimitedKeys(sm2Set, 8)
	obs.SM3Drivers = sortedLimitedKeys(sm3Set, 8)
	obs.SM4Drivers = sortedLimitedKeys(sm4Set, 8)
	obs.ZUCDrivers = sortedLimitedKeys(zucSet, 8)
	obs.SM4HWAccel = sortedLimitedKeys(sm4HWSet, 8)

	if len(obs.AES256Drivers) > 0 {
		obs.AES256Status = "available"
	} else if obs.BlocksParsed == 0 {
		obs.AES256Status = "unknown"
	}

	if len(obs.SM3Drivers) > 0 && len(obs.SM4Drivers) > 0 {
		obs.GMKernelStatus = "available"
	} else if len(obs.SM2Drivers) > 0 || len(obs.SM3Drivers) > 0 || len(obs.SM4Drivers) > 0 || len(obs.ZUCDrivers) > 0 {
		obs.GMKernelStatus = "partial"
	} else if obs.BlocksParsed == 0 {
		obs.GMKernelStatus = "unknown"
	}
	return obs
}

func matchesKernelAlg(name, alg string) bool {
	if name == alg {
		return true
	}
	// Match standard Linux crypto API template wrappers like "cbc(sm4)", "gcm(sm4)", "hmac(sm3)", "xts(sm4)"
	if strings.HasSuffix(name, "("+alg+")") {
		prefix := strings.TrimSuffix(name, "("+alg+")")
		switch prefix {
		case "ecb", "cbc", "ctr", "cfb", "ofb", "xts", "gcm", "ccm", "hmac", "cmac", "xcbc":
			return true
		}
	}
	return false
}

// isKnownSM4HWAccelDriver matches documented Linux kernel SM4 hardware acceleration drivers only
// (never generic substrings like "ce" or "avx" alone — Codex P1-9).
func isKnownSM4HWAccelDriver(driver string) bool {
	low := strings.ToLower(strings.TrimSpace(driver))
	exactOrPrefix := []string{
		"sm4-ce",
		"ecb-sm4-ce",
		"cbc-sm4-ce",
		"ctr-sm4-ce",
		"xts-sm4-ce",
		"gcm-sm4-ce",
		"sm4-neon",
		"sm4-aesni-avx",
		"sm4-aesni-avx2",
		"sm4-avx",
		"sm4-ni",
		"hisi_sec",
		"hisi-sec",
		"ccp-",
		"ccp_",
	}
	for _, p := range exactOrPrefix {
		if low == p || strings.HasPrefix(low, p) || strings.Contains(low, "("+p) {
			return true
		}
	}
	return false
}

func sortedLimitedKeys(m map[string]bool, limit int) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}
