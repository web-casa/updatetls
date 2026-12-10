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
// It does NOT assert process-level TLS usage, FIPS 140-3 module validation, or CNSA 2.0 compliance (Codex P1-10).
type KernelCryptoObservation struct {
	Provenance     string   `json:"provenance"` // "host_proc" | "host_root_bind" | "unavailable"
	AES256Status   string   `json:"aes256Status"` // "available" | "not_observed" | "unknown"
	AES256Drivers  []string `json:"aes256Drivers,omitempty"`
	SHA384Drivers  []string `json:"sha384Drivers,omitempty"`
	SHA512Drivers  []string `json:"sha512Drivers,omitempty"`
	BlocksParsed   int      `json:"blocksParsed"`
	FailedSelftest int      `json:"failedSelftest,omitempty"`
}

// InspectKernelCrypto reads /proc/crypto via os.OpenRoot (up to 2 MiB) and extracts verified
// passed, non-internal AES-256, SHA-384, and SHA-512 kernel driver registrations.
func InspectKernelCrypto(hostRootDir string) *KernelCryptoObservation {
	rootPath := "/"
	prov := "host_proc"
	if strings.TrimSpace(hostRootDir) != "" {
		rootPath = filepath.Clean(hostRootDir)
		prov = "host_root_bind"
	}
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return &KernelCryptoObservation{Provenance: "unavailable", AES256Status: "unknown"}
	}
	defer root.Close()

	text, ok, _ := readConfinedRootFile(root, "/proc/crypto", maxProcCryptoBytes)
	if !ok {
		return &KernelCryptoObservation{Provenance: "unavailable", AES256Status: "unknown"}
	}
	return ParseProcCrypto(text, prov)
}

// ParseProcCrypto parses Linux /proc/crypto stanzas enforcing selftest=="passed", internal!="yes",
// and exact min_keysize <= 32 <= max_keysize bounds for AES-256.
func ParseProcCrypto(text, provenance string) *KernelCryptoObservation {
	obs := &KernelCryptoObservation{
		Provenance:   provenance,
		AES256Status: "not_observed",
	}
	aesSet := make(map[string]bool)
	sha384Set := make(map[string]bool)
	sha512Set := make(map[string]bool)

	flush := func(b map[string]string) {
		if len(b) == 0 {
			return
		}
		obs.BlocksParsed++
		selftest := strings.ToLower(strings.TrimSpace(b["selftest"]))
		if selftest != "passed" {
			if selftest != "" && selftest != "unknown" {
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
	if len(obs.AES256Drivers) > 0 {
		obs.AES256Status = "available"
	} else if obs.BlocksParsed == 0 {
		obs.AES256Status = "unknown"
	}
	return obs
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
