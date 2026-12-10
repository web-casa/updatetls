package host

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

const (
	maxCPUInfoBytes       = 2 * 1024 * 1024 // 2 MiB cap for /proc/cpuinfo
	maxPKCS11Files        = 64
	maxPKCS11FileBytes    = 32 * 1024 // 32 KiB per .module file
	maxSDFDirEntries      = 4096
	maxPCIDevices         = 256
	maxSysfsAttrBytes     = 64
)

// XinchuangDiscovery holds bounded, strictly read-only host observations for Chinese domestic CPU
// candidates, PKCS#11 module declarations, SDF/SKF middleware presence, and PCIe crypto accelerators.
// Never opens or dlopens vendor libraries and never accesses keys or PINs.
type XinchuangDiscovery struct {
	Provenance      string   `json:"provenance"` // "live_host" | "host_root" | "unavailable"
	CPUVendor       string   `json:"cpuVendor,omitempty"`
	CPUModel        string   `json:"cpuModel,omitempty"`
	CPUFlagsGM      []string `json:"cpuFlagsGm,omitempty"`
	PKCS11Modules   []string `json:"pkcs11Modules,omitempty"`
	SDFMiddleware   []string `json:"sdfMiddleware,omitempty"`
	PCIAccelerators []string `json:"pciAccelerators,omitempty"`
	Truncated       bool     `json:"truncated,omitempty"`
	Notes           []string `json:"notes,omitempty"`
}

// InspectXinchuangHost performs confined, read-only Xinchuang CPU/middleware/accelerator metadata discovery
// anchored to a single os.OpenRoot handle (Codex P1-8 & P1-9).
func InspectXinchuangHost(hostRootDir string) *XinchuangDiscovery {
	rootPath := "/"
	prov := "live_host"
	if strings.TrimSpace(hostRootDir) != "" {
		rootPath = filepath.Clean(hostRootDir)
		prov = "host_root"
	}
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return &XinchuangDiscovery{Provenance: "unavailable"}
	}
	defer root.Close()

	out := &XinchuangDiscovery{Provenance: prov}

	// 1. /proc/cpuinfo (domestic CPU vendor candidates & sm3/sm4 instruction flags)
	if cpuText, ok, _ := readConfinedRootFile(root, "/proc/cpuinfo", maxCPUInfoBytes+1); ok {
		trunc := int64(len(cpuText)) > maxCPUInfoBytes
		if trunc {
			cpuText = cpuText[:maxCPUInfoBytes]
		}
		vendor, model, gmFlags := ParseCPUInfoXinchuang(cpuText, runtime.GOARCH)
		out.CPUVendor = vendor
		out.CPUModel = model
		out.CPUFlagsGM = gmFlags
		if trunc {
			out.Truncated = true
			out.Notes = append(out.Notes, "/proc/cpuinfo exceeded 2 MiB read bound (truncated)")
		}
	}

	// 2. /etc/pkcs11/modules/*.module (read-only text parse; NEVER opens the referenced module path)
	mods, pkcsTrunc := inspectPKCS11Modules(root)
	out.PKCS11Modules = mods
	if pkcsTrunc {
		out.Truncated = true
		out.Notes = append(out.Notes, "/etc/pkcs11/modules scan reached safety entry/byte limit (truncated)")
	}

	// 3. Standard system library dirs for SDF/SKF middleware filename presence (ReadDir ONLY; never opens .so)
	sdfs, sdfTrunc := inspectSDFMiddlewarePresence(root)
	out.SDFMiddleware = sdfs
	if sdfTrunc {
		out.Truncated = true
		out.Notes = append(out.Notes, "SDF/SKF library directory scan reached safety entry limit (truncated)")
	}

	// 4. /sys/bus/pci/devices/* (read-only symlink check confined strictly under sys/devices)
	pcis, pciTrunc := inspectPCICryptoAccelerators(root)
	out.PCIAccelerators = pcis
	if pciTrunc {
		out.Truncated = true
		out.Notes = append(out.Notes, "/sys/bus/pci/devices scan reached 256-device safety limit (truncated)")
	}

	return out
}

// ParseCPUInfoXinchuang extracts domestic CPU vendor candidates and GM/T ISA flags (sm3, sm4)
// from Linux /proc/cpuinfo text. Always labels vendor strings as candidates with provenance.
func ParseCPUInfoXinchuang(text, arch string) (vendorCandidate, modelName string, gmFlags []string) {
	flagSet := make(map[string]bool)
	var vendorID, cpuImpl, model, sysType string

	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:idx]))
		v := strings.TrimSpace(line[idx+1:])

		switch k {
		case "vendor_id":
			if vendorID == "" {
				vendorID = v
			}
		case "cpu implementer":
			if cpuImpl == "" {
				cpuImpl = strings.ToLower(v)
			}
		case "model name", "hardware":
			if model == "" {
				model = v
			}
		case "system type":
			if sysType == "" {
				sysType = v
			}
		case "features", "flags":
			for _, tok := range strings.Fields(strings.ToLower(v)) {
				if tok == "sm3" || tok == "sm4" {
					flagSet[tok] = true
				}
			}
		}
	}

	lowModel := strings.ToLower(model + " " + sysType)
	switch {
	case strings.EqualFold(vendorID, "HygonGenuine") || strings.Contains(lowModel, "hygon"):
		vendorCandidate = "Hygon (x86_64 vendor_id candidate)"
	case strings.EqualFold(vendorID, "CentaurHauls") || strings.EqualFold(vendorID, "Shanghai") || strings.Contains(lowModel, "zhaoxin") || strings.Contains(lowModel, "kaixian") || strings.Contains(lowModel, "kaisheng"):
		vendorCandidate = "Zhaoxin (x86_64 vendor_id candidate)"
	case cpuImpl == "0x48" || strings.Contains(lowModel, "kunpeng") || strings.Contains(lowModel, "hisilicon"):
		vendorCandidate = "Kunpeng / HiSilicon (ARM implementer 0x48 candidate)"
	case cpuImpl == "0x70" || strings.Contains(lowModel, "phytium"):
		vendorCandidate = "Phytium (ARM implementer 0x70 candidate)"
	case strings.Contains(lowModel, "loongson") || strings.Contains(lowModel, "loongarch") || arch == "loong64":
		vendorCandidate = "Loongson (LoongArch64 candidate)"
	}

	if len(model) > 120 {
		model = model[:120]
	}
	return vendorCandidate, model, sortedLimitedKeys(flagSet, 8)
}

func inspectPKCS11Modules(root *os.Root) ([]string, bool) {
	dir, err := root.Open("etc/pkcs11/modules")
	if err != nil {
		return nil, false
	}
	defer dir.Close()
	entries, err := dir.ReadDir(maxPKCS11Files + 1)
	if err != nil {
		return nil, false
	}
	truncated := false
	if len(entries) > maxPKCS11Files {
		truncated = true
		entries = entries[:maxPKCS11Files]
	}
	seen := make(map[string]bool)
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(strings.ToLower(name), ".module") {
			continue
		}
		text, ok, _ := readConfinedRootFile(root, "/etc/pkcs11/modules/"+name, maxPKCS11FileBytes+1)
		if int64(len(text)) > maxPKCS11FileBytes {
			truncated = true
			text = text[:maxPKCS11FileBytes]
		}
		if !ok {
			continue
		}
		modBase := parsePKCS11ModuleDirective(text)
		if modBase != "" {
			seen[name+":"+modBase] = true
		} else {
			seen[name] = true
		}
	}
	if len(seen) > 32 {
		truncated = true
	}
	return sortedLimitedKeys(seen, 32), truncated
}

func parsePKCS11ModuleDirective(text string) string {
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(strings.ToLower(line), "module:") {
			val := strings.TrimSpace(line[len("module:"):])
			if val != "" {
				// Report only basename; NEVER open or execute the path referenced in .module (Codex P1-8)
				return filepath.Base(val)
			}
		}
	}
	return ""
}

func inspectSDFMiddlewarePresence(root *os.Root) ([]string, bool) {
	candidateDirs := []string{
		"usr/lib",
		"usr/lib64",
		"usr/local/lib",
		"usr/local/lib64",
		"usr/lib/x86_64-linux-gnu",
		"usr/lib/aarch64-linux-gnu",
		"usr/lib/loongarch64-linux-gnu",
	}
	seen := make(map[string]bool)
	truncated := false

	for _, relDir := range candidateDirs {
		d, err := root.Open(relDir)
		if err != nil {
			continue
		}
		entries, rErr := d.ReadDir(maxSDFDirEntries + 1)
		_ = d.Close()
		if rErr != nil {
			continue
		}
		if len(entries) > maxSDFDirEntries {
			truncated = true
			entries = entries[:maxSDFDirEntries]
		}
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			base := ent.Name()
			if isKnownGMSDFMiddlewareName(base) {
				seen[base] = true
			}
		}
	}
	if len(seen) > 32 {
		truncated = true
	}
	return sortedLimitedKeys(seen, 32), truncated
}

func isKnownGMSDFMiddlewareName(base string) bool {
	low := strings.ToLower(strings.TrimSpace(base))
	if !strings.Contains(low, ".so") {
		return false
	}
	prefixes := []string{
		"libswsds.so",     // Sansec (三未信安) GM/T 0018 SDF
		"libsdf",          // Generic GM/T 0018 SDF middleware
		"libtass",         // Tass (江南天安) SDF/HSM
		"libskf",          // GM/T 0016 SKF UKey middleware
		"libgm3000",       // Longmai GM3000 SKF
		"libfisher",       // Yuweng (渔翁) SDF
		"libhsm_sdf",      // HSM SDF
		"libtongsuo.so",   // Tongsuo shared library
		"libgmssl.so",     // GmSSL shared library
		"libhitls_tls.so", // openHiTLS TLS shared library
	}
	for _, p := range prefixes {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}

// inspectPCICryptoAccelerators enumerates sys/bus/pci/devices/* using a separately anchored
// sys/devices os.Root so every resolved path component and vendor/device/class attribute open
// is kernel-confined strictly beneath sys/devices (preventing sub-component symlink escapes — Codex P1-4).
func inspectPCICryptoAccelerators(root *os.Root) ([]string, bool) {
	dir, err := root.Open("sys/bus/pci/devices")
	if err != nil {
		return nil, false
	}
	defer dir.Close()
	sysDevRoot, devErr := root.OpenRoot("sys/devices")
	if devErr != nil {
		return nil, false
	}
	defer sysDevRoot.Close()

	entries, err := dir.ReadDir(maxPCIDevices + 1)
	if err != nil {
		return nil, false
	}
	truncated := false
	if len(entries) > maxPCIDevices {
		truncated = true
		entries = entries[:maxPCIDevices]
	}

	var found []string
	for _, ent := range entries {
		slot := ent.Name()
		linkRel := "sys/bus/pci/devices/" + slot
		devSubRel, ok := resolveConfinedPCISymlink(root, linkRel)
		if !ok {
			continue
		}
		vendor := readSmallSysfsHex(sysDevRoot, devSubRel+"/vendor")
		device := readSmallSysfsHex(sysDevRoot, devSubRel+"/device")
		class := readSmallSysfsHex(sysDevRoot, devSubRel+"/class")
		if vendor == "" || class == "" {
			continue
		}
		label := classifyPCICryptoAccelerator(vendor, device, class)
		if label != "" {
			found = append(found, label)
		}
	}
	sort.Strings(found)
	if len(found) > 16 {
		found = found[:16]
		truncated = true
	}
	return found, truncated
}

// resolveConfinedPCISymlink resolves a sys/bus/pci/devices/<slot> relative symlink and returns
// the subpath strictly relative to "sys/devices/" (rejecting absolute or escaping targets).
func resolveConfinedPCISymlink(root *os.Root, linkRel string) (string, bool) {
	st, err := root.Lstat(linkRel)
	if err != nil {
		return "", false
	}
	if st.Mode()&os.ModeSymlink == 0 {
		return "", false
	}
	target, err := root.Readlink(linkRel)
	if err != nil || target == "" || filepath.IsAbs(target) {
		return "", false
	}
	joined := filepath.Clean(filepath.Join(filepath.Dir(linkRel), target))
	if !strings.HasPrefix(joined, "sys/devices/") || strings.Contains(joined, "..") {
		return "", false
	}
	sub := strings.TrimPrefix(joined, "sys/devices/")
	if sub == "" || strings.HasPrefix(sub, "/") {
		return "", false
	}
	return sub, true
}

func readSmallSysfsHex(sysDevRoot *os.Root, relPath string) string {
	st, err := sysDevRoot.Lstat(relPath)
	if err != nil || !st.Mode().IsRegular() {
		return ""
	}
	f, err := sysDevRoot.Open(relPath)
	if err != nil {
		return ""
	}
	defer f.Close()
	buf, err := io.ReadAll(io.LimitReader(f, maxSysfsAttrBytes))
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(string(buf)))
}

// classifyPCICryptoAccelerator identifies documented PCI cryptographic accelerators using exact
// vendor/device IDs or PCI base class 0x10 (Encryption Controller). Always labeled as candidate.
func classifyPCICryptoAccelerator(vendor, device, class string) string {
	// PCI class 0x1080xx = Other Encryption Controller, 0x1000xx = Network & Computing Encryption
	isCryptoClass := strings.HasPrefix(class, "0x1080") || strings.HasPrefix(class, "0x1000")
	switch {
	case vendor == "0x19e5" && (device == "0xa255" || device == "0xa256"):
		return vendor + ":" + device + " (HiSilicon SEC accelerator candidate)"
	case vendor == "0x1d94" && isCryptoClass:
		return vendor + ":" + device + " (Hygon CCP accelerator candidate)"
	case isCryptoClass:
		return vendor + ":" + device + " class=" + class + " (PCIe encryption controller candidate)"
	default:
		return ""
	}
}
