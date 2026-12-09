package host

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	MaxProcScanPIDs     = 2048
	MaxProcScanFDs      = 65536
	MaxProcScanDuration = 2 * time.Second
	MaxMapsLines        = 16384
	MaxNetLines         = 65536
)

// DiscoverListenersAndProcesses enumerates TCP/TCP6 LISTEN sockets in the current network namespace
// and performs a bounded single-pass /proc/<pid>/fd scan to attribute owning processes, mapped
// crypto libraries, and ELF/Go build metadata.
func DiscoverListenersAndProcesses(procRoot string) *DiscoveryResult {
	if procRoot == "" {
		procRoot = "/proc"
	}
	res := &DiscoveryResult{
		Listeners:     []ListenerEntry{},
		NamespaceNote: "Scoped to the current Linux network and PID namespace; containers or other namespaces are not inspected.",
	}

	listeners, warnings := readProcNetListeners(procRoot)
	res.Warnings = append(res.Warnings, warnings...)
	if len(listeners) == 0 {
		return res
	}

	// Build target inode lookup set
	wantedInodes := make(map[string]struct{}, len(listeners))
	for _, l := range listeners {
		if l.Inode != "" && l.Inode != "0" {
			wantedInodes[l.Inode] = struct{}{}
		}
	}

	inodeToPIDs, permDenied, budgetHit, scanWarn := mapSocketInodesToPIDs(procRoot, wantedInodes)
	res.PermissionDeniedFD = permDenied
	res.BudgetExhausted = budgetHit
	if scanWarn != "" {
		res.Warnings = append(res.Warnings, scanWarn)
	}

	// Inspect each matched PID once (deduplicated)
	pidCache := make(map[int]ProcessOwner)
	for _, pids := range inodeToPIDs {
		for _, pid := range pids {
			if _, ok := pidCache[pid]; !ok {
				pidCache[pid] = inspectPID(procRoot, pid)
			}
		}
	}

	for i := range listeners {
		pids := inodeToPIDs[listeners[i].Inode]
		if len(pids) > 0 {
			sort.Ints(pids)
			for _, pid := range pids {
				listeners[i].Owners = append(listeners[i].Owners, pidCache[pid])
			}
			listeners[i].OwnershipStatus = "resolved"
		} else if budgetHit {
			listeners[i].OwnershipStatus = "budget_exhausted"
		} else if permDenied > 0 {
			listeners[i].OwnershipStatus = "permission_denied"
		} else {
			listeners[i].OwnershipStatus = "not_found"
		}
	}

	res.Listeners = listeners
	return res
}

func readProcNetListeners(procRoot string) ([]ListenerEntry, []string) {
	var out []ListenerEntry
	var warnings []string
	seen := make(map[string]bool)

	for _, entry := range []struct {
		family string
		rel    string
		isV6   bool
	}{
		{"tcp", "net/tcp", false},
		{"tcp6", "net/tcp6", true},
	} {
		full := filepath.Join(procRoot, entry.rel)
		f, err := os.Open(full)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("could not read %s: %v", full, err))
			continue
		}
		sc := bufio.NewScanner(f)
		lineNo := 0
		for sc.Scan() {
			lineNo++
			if lineNo > MaxNetLines {
				warnings = append(warnings, fmt.Sprintf("truncated %s at %d lines (safety cap)", full, MaxNetLines))
				break
			}
			if lineNo == 1 {
				continue // header
			}
			fields := strings.Fields(sc.Text())
			if len(fields) < 10 || fields[3] != "0A" { // 0A == TCP_LISTEN
				continue
			}
			parts := strings.Split(fields[1], ":")
			if len(parts) != 2 {
				continue
			}
			portVal, err := strconv.ParseInt(parts[1], 16, 32)
			if err != nil || portVal <= 0 || portVal > 65535 {
				continue
			}
			var ip netip.Addr
			var ok bool
			if entry.isV6 {
				ip, ok = ParseProcHexIPv6(parts[0])
			} else {
				ip, ok = ParseProcHexIPv4(parts[0])
			}
			if !ok {
				continue
			}
			inode := fields[9]
			ipv4Mapped := entry.isV6 && ip.Is4In6()
			wildcard := ip.IsUnspecified()
			addrStr := fmt.Sprintf("%s:%d", ip.String(), portVal)
			if ip.Is6() {
				addrStr = fmt.Sprintf("[%s]:%d", ip.String(), portVal)
			}
			dedupKey := entry.family + "|" + addrStr + "|" + inode
			if seen[dedupKey] {
				continue
			}
			seen[dedupKey] = true
			out = append(out, ListenerEntry{
				Family:     entry.family,
				IP:         ip.String(),
				Port:       int(portVal),
				Addr:       addrStr,
				Inode:      inode,
				Wildcard:   wildcard,
				IPv4Mapped: ipv4Mapped,
			})
		}
		if err := sc.Err(); err != nil {
			warnings = append(warnings, fmt.Sprintf("scanner error reading %s: %v", full, err))
		}
		_ = f.Close()
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Addr < out[j].Addr
	})
	return out, warnings
}

// ParseProcHexIPv4 parses Linux /proc/net/tcp hex IPv4 strings (host byte order; little-endian on amd64/arm64).
func ParseProcHexIPv4(hexStr string) (netip.Addr, bool) {
	if len(hexStr) != 8 {
		return netip.Addr{}, false
	}
	v, err := strconv.ParseUint(hexStr, 16, 32)
	if err != nil {
		return netip.Addr{}, false
	}
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], uint32(v))
	return netip.AddrFrom4(b), true
}

// ParseProcHexIPv6 parses Linux /proc/net/tcp6 32-char hex IPv6 addresses (4 little-endian 32-bit words on LE CPUs).
func ParseProcHexIPv6(hexStr string) (netip.Addr, bool) {
	if len(hexStr) != 32 {
		return netip.Addr{}, false
	}
	raw, err := hex.DecodeString(hexStr)
	if err != nil || len(raw) != 16 {
		return netip.Addr{}, false
	}
	var b [16]byte
	for i := 0; i < 16; i += 4 {
		b[i] = raw[i+3]
		b[i+1] = raw[i+2]
		b[i+2] = raw[i+1]
		b[i+3] = raw[i]
	}
	return netip.AddrFrom16(b), true
}

func mapSocketInodesToPIDs(procRoot string, wanted map[string]struct{}) (map[string][]int, int, bool, string) {
	inodeToPIDs := make(map[string][]int)
	if len(wanted) == 0 {
		return inodeToPIDs, 0, false, ""
	}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return inodeToPIDs, 0, false, fmt.Sprintf("could not enumerate %s: %v", procRoot, err)
	}

	deadline := time.Now().Add(MaxProcScanDuration)
	pidsScanned := 0
	fdsScanned := 0
	permDenied := 0
	budgetHit := false

	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		pidsScanned++
		if pidsScanned > MaxProcScanPIDs || time.Now().After(deadline) {
			budgetHit = true
			break
		}

		fdDir := filepath.Join(procRoot, e.Name(), "fd")
		fdEntries, err := os.ReadDir(fdDir)
		if err != nil {
			if os.IsPermission(err) {
				permDenied++
			}
			continue
		}

		matchedInodeForPID := make(map[string]bool)
		for _, fde := range fdEntries {
			fdsScanned++
			if fdsScanned > MaxProcScanFDs || time.Now().After(deadline) {
				budgetHit = true
				break
			}
			link, err := os.Readlink(filepath.Join(fdDir, fde.Name()))
			if err != nil {
				continue
			}
			if strings.HasPrefix(link, "socket:[") && strings.HasSuffix(link, "]") {
				ino := link[len("socket:[") : len(link)-1]
				if _, ok := wanted[ino]; ok && !matchedInodeForPID[ino] {
					matchedInodeForPID[ino] = true
					inodeToPIDs[ino] = append(inodeToPIDs[ino], pid)
				}
			}
		}
		if budgetHit {
			break
		}
	}

	warn := ""
	if budgetHit {
		warn = fmt.Sprintf("procfs socket attribution reached safety budget (PIDs=%d, FDs=%d); some listeners may show ownershipStatus=budget_exhausted", pidsScanned, fdsScanned)
	}
	return inodeToPIDs, permDenied, budgetHit, warn
}

func readPIDStartTime(procRoot string, pid int) string {
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return ""
	}
	// Field 2 (comm) can contain spaces/parentheses; anchor after last ')'
	s := string(b)
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 || idx+2 >= len(s) {
		return ""
	}
	rest := strings.Fields(s[idx+2:])
	// After ')', field 3 (state) is rest[0], so field 22 (starttime) is rest[19]
	if len(rest) > 19 {
		return rest[19]
	}
	return ""
}

func inspectPID(procRoot string, pid int) ProcessOwner {
	owner := ProcessOwner{PID: pid}
	pidDir := filepath.Join(procRoot, strconv.Itoa(pid))
	startBefore := readPIDStartTime(procRoot, pid)

	if commBytes, err := os.ReadFile(filepath.Join(pidDir, "comm")); err == nil {
		owner.Comm = strings.TrimSpace(string(commBytes))
	}

	exeLinkPath := filepath.Join(pidDir, "exe")
	if target, err := os.Readlink(exeLinkPath); err == nil {
		if strings.HasSuffix(target, " (deleted)") {
			owner.ExeDeleted = true
			owner.ExePath = strings.TrimSuffix(target, " (deleted)")
		} else {
			owner.ExePath = target
		}
	} else if os.IsPermission(err) {
		owner.InspectError = "permission denied reading /proc/<pid>/exe"
	}

	// Parse /proc/<pid>/maps with dev:inode deduplication
	libs, mapsErr := ParseProcMapsCryptoLibs(filepath.Join(pidDir, "maps"))
	if mapsErr == nil {
		owner.CryptoLibs = libs
	} else if owner.InspectError == "" && os.IsPermission(mapsErr) {
		owner.InspectError = "permission denied reading /proc/<pid>/maps"
	}

	// Inspect the executable via /proc/<pid>/exe handle directly (works even across deleted/renamed paths where permitted)
	if elfRes, err := InspectExecutable(exeLinkPath); err == nil && elfRes != nil {
		owner.GoVersion = elfRes.GoVersion
		owner.DTNeeded = elfRes.DTNeeded
		owner.CryptoHints = elfRes.CryptoHints
	} else if err != nil && owner.InspectError == "" {
		owner.InspectError = "executable inspection skipped: " + err.Error()
	}

	// Guard against PID reuse during inspection: discard ALL attributed fields if start time changed (Pi P2-13)
	startAfter := readPIDStartTime(procRoot, pid)
	if startBefore != "" && startAfter != "" && startBefore != startAfter {
		owner = ProcessOwner{
			PID:          pid,
			InspectError: "PID changed start time during inspection (process exited or PID reused); discarding attribution",
		}
	}

	return owner
}

// ParseProcMapsCryptoLibs reads a /proc/<pid>/maps file, identifies mapped TLS/crypto libraries,
// deduplicates multiple memory segments by device:inode (or path fallback), and flags "(deleted)" mappings.
func ParseProcMapsCryptoLibs(mapsPath string) ([]MappedCryptoLib, error) {
	f, err := os.Open(mapsPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	seen := make(map[string]bool)
	var out []MappedCryptoLib
	sc := bufio.NewScanner(f)
	lines := 0
	for sc.Scan() {
		lines++
		if lines > MaxMapsLines {
			break
		}
		line := sc.Text()
		fields := strings.Fields(line)
		// Format: addr perms offset dev inode [pathname...]
		if len(fields) < 6 {
			continue
		}
		dev := fields[3]
		inode := fields[4]
		pathPart := strings.Join(fields[5:], " ")
		if !strings.HasPrefix(pathPart, "/") {
			continue
		}
		deleted := false
		cleanPath := pathPart
		if strings.HasSuffix(cleanPath, " (deleted)") {
			deleted = true
			cleanPath = strings.TrimSuffix(cleanPath, " (deleted)")
		}
		kind := classifyCryptoLib(filepath.Base(cleanPath))
		if kind == "" {
			continue
		}
		devIno := dev + ":" + inode
		dedupKey := devIno + "|" + cleanPath
		if seen[dedupKey] {
			continue
		}
		seen[dedupKey] = true
		out = append(out, MappedCryptoLib{
			Path:        cleanPath,
			DeviceInode: devIno,
			Deleted:     deleted,
			LibraryKind: kind,
		})
	}
	return out, sc.Err()
}

func classifyCryptoLib(base string) string {
	low := strings.ToLower(base)
	switch {
	case strings.HasPrefix(low, "libssl.so"):
		return "libssl"
	case strings.HasPrefix(low, "libcrypto.so"):
		return "libcrypto"
	case strings.HasPrefix(low, "libgnutls.so"):
		return "libgnutls"
	case strings.HasPrefix(low, "libnss3.so") || strings.HasPrefix(low, "libssl3.so"):
		return "libnss"
	case strings.HasPrefix(low, "libwolfssl.so"):
		return "libwolfssl"
	default:
		return ""
	}
}
