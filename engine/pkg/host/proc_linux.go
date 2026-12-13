package host

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	MaxProcScanPIDs         = 2048
	MaxProcScanFDs          = 65536
	MaxProcScanDuration     = 2 * time.Second
	MaxMapsLines            = 16384
	MaxNetLines             = 65536
	MaxLibVersionBytes      = 16 * 1024 * 1024 // 16MB cap per mapped .so
	MaxTotalLibVersionBytes = 64 * 1024 * 1024 // 64MB total cap across entire discovery pass
	MaxUniqueLibScans       = 16               // Max distinct mapped libraries scanned per pass
)

type libScanBudget struct {
	deadline       time.Time
	remainingBytes int64
	remainingLibs  int
	exhausted      bool
}

type libVersionCacheEntry struct {
	family  string
	version string
}

var (
	cgroupUnitRe  = regexp.MustCompile(`/([^/\s]+\.(?:service|scope))$`)
	opensslVerRe   = regexp.MustCompile(`OpenSSL (\d+\.\d+\.\d+[a-z]?)(?:-\w+)? +\d{1,2} \w{3} \d{4}`)
	tongsuoVerRe   = regexp.MustCompile(`Tongsuo (\d+\.\d+\.\d+[a-z]?)(?:-\w+)?`)
	babasslVerRe   = regexp.MustCompile(`BabaSSL (\d+\.\d+\.\d+[a-z]?)(?:-\w+)?`)
	gmsslVerRe     = regexp.MustCompile(`GmSSL (\d+\.\d+\.\d+)`)
	openhitlsVerRe = regexp.MustCompile(`openHiTLS (\d+\.\d+\.\d+)`)
	libresslVerRe  = regexp.MustCompile(`LibreSSL (\d+\.\d+\.\d+)`)
	awslcVerRe     = regexp.MustCompile(`AWS-LC (\d+\.\d+\.\d+)`)
	gnutlsVerRe    = regexp.MustCompile(`GnuTLS (\d+\.\d+\.\d+)`)
	nssVerRe       = regexp.MustCompile(`Version: NSS (\d+\.\d+(?:\.\d+)?)`)
	wolfsslVerRe   = regexp.MustCompile(`wolfSSL (\d+\.\d+\.\d+)`)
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

	// Inspect each matched PID once (deduplicated) under a shared time/byte/library budget (Codex P2-6 & Pi P2-5)
	pidCache := make(map[int]ProcessOwner)
	libCache := make(map[string]libVersionCacheEntry)
	exeCache := make(map[string]*ELFInspectResult)
	budget := &libScanBudget{
		deadline:       time.Now().Add(MaxProcScanDuration),
		remainingBytes: MaxTotalLibVersionBytes,
		remainingLibs:  MaxUniqueLibScans,
	}
	for _, pids := range inodeToPIDs {
		for _, pid := range pids {
			if _, ok := pidCache[pid]; !ok {
				pidCache[pid] = inspectPID(procRoot, pid, libCache, exeCache, budget)
			}
		}
	}
	if budget.exhausted {
		res.BudgetExhausted = true
		res.Warnings = append(res.Warnings, "mapped library embedded-version inspection reached safety budget (time/bytes/count); remaining mapped libraries left with unknown embedded version")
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

// ParseProcHexIPv4 parses Linux /proc/net/tcp hex IPv4 strings (host byte order via binary.NativeEndian).
func ParseProcHexIPv4(hexStr string) (netip.Addr, bool) {
	if len(hexStr) != 8 {
		return netip.Addr{}, false
	}
	v, err := strconv.ParseUint(hexStr, 16, 32)
	if err != nil {
		return netip.Addr{}, false
	}
	var b [4]byte
	binary.NativeEndian.PutUint32(b[:], uint32(v))
	return netip.AddrFrom4(b), true
}

// ParseProcHexIPv6 parses Linux /proc/net/tcp6 32-char hex IPv6 addresses (4 host-byte-order 32-bit words).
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
		w := binary.BigEndian.Uint32(raw[i : i+4])
		binary.NativeEndian.PutUint32(b[i:i+4], w)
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

func inspectPID(procRoot string, pid int, libCache map[string]libVersionCacheEntry, exeCache map[string]*ELFInspectResult, budget *libScanBudget) ProcessOwner {
	owner := ProcessOwner{PID: pid}
	pidDir := filepath.Join(procRoot, strconv.Itoa(pid))
	startBefore := readPIDStartTime(procRoot, pid)

	if commBytes, err := os.ReadFile(filepath.Join(pidDir, "comm")); err == nil {
		owner.Comm = strings.TrimSpace(string(commBytes))
	}

	if cgBytes, err := os.ReadFile(filepath.Join(pidDir, "cgroup")); err == nil {
		if len(cgBytes) > 64*1024 {
			cgBytes = cgBytes[:64*1024]
		}
		owner.SystemdUnit = ParseCgroupSystemdUnit(string(cgBytes))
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

	// Parse /proc/<pid>/maps with dev:inode deduplication and bounded embedded version extraction
	libs, mapsErr := ParseProcMapsCryptoLibs(filepath.Join(pidDir, "maps"))
	if mapsErr == nil {
		enrichMappedCryptoLibs(pidDir, libs, libCache, budget)
		owner.CryptoLibs = libs
	} else if owner.InspectError == "" && os.IsPermission(mapsErr) {
		owner.InspectError = "permission denied reading /proc/<pid>/maps"
	}

	// Inspect the executable via /proc/<pid>/exe handle directly, deduplicating by dev:inode across multi-worker daemons (Pi P2-5)
	var exeKey string
	if st, stErr := os.Stat(exeLinkPath); stErr == nil {
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			exeKey = fmt.Sprintf("%d:%d:%d", sys.Dev, sys.Ino, st.Size())
		}
	}
	var elfRes *ELFInspectResult
	var elfErr error
	if exeKey != "" {
		if cached, ok := exeCache[exeKey]; ok {
			elfRes = cached
		} else {
			elfRes, elfErr = InspectExecutable(exeLinkPath)
			if elfErr == nil && elfRes != nil {
				exeCache[exeKey] = elfRes
			}
		}
	} else {
		elfRes, elfErr = InspectExecutable(exeLinkPath)
	}
	if elfErr == nil && elfRes != nil {
		owner.GoVersion = elfRes.GoVersion
		owner.DTNeeded = elfRes.DTNeeded
		owner.CryptoHints = elfRes.CryptoHints
	} else if elfErr != nil && owner.InspectError == "" {
		owner.InspectError = "executable inspection skipped: " + elfErr.Error()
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
			AddrRange:   fields[0],
			Deleted:     deleted,
			LibraryKind: kind,
		})
	}
	return out, sc.Err()
}

func classifyCryptoLib(base string) string {
	low := strings.ToLower(base)
	switch {
	case strings.HasPrefix(low, "libtongsuo.so"):
		return "libtongsuo"
	case strings.HasPrefix(low, "libgmssl.so"):
		return "libgmssl"
	case strings.HasPrefix(low, "libhitls_tls.so") || strings.HasPrefix(low, "libhitls_crypto.so") || strings.HasPrefix(low, "libhitls_bsl.so"):
		return "libhitls"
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

// ParseCgroupSystemdUnit extracts the systemd unit (e.g. nginx.service) from /proc/<pid>/cgroup text.
func ParseCgroupSystemdUnit(text string) string {
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		if m := cgroupUnitRe.FindStringSubmatch(parts[2]); len(m) == 2 {
			return m[1]
		}
	}
	return ""
}

func enrichMappedCryptoLibs(pidDir string, libs []MappedCryptoLib, cache map[string]libVersionCacheEntry, budget *libScanBudget) {
	for i := range libs {
		lib := &libs[i]
		cacheKey := lib.DeviceInode + "|" + lib.LibraryKind
		if lib.Deleted {
			cacheKey += "|del|" + pidDir
		}
		if cache != nil && lib.DeviceInode != "" && lib.DeviceInode != "00:00:0" {
			if hit, ok := cache[cacheKey]; ok {
				lib.ForkFamily = hit.family
				lib.EmbeddedVersion = hit.version
				continue
			}
		}

		if budget != nil {
			if budget.remainingLibs <= 0 || budget.remainingBytes <= 0 || time.Now().After(budget.deadline) {
				budget.exhausted = true
				return
			}
		}

		f := openVerifiedMappedLibrary(pidDir, *lib)
		if f == nil {
			continue
		}
		perLibLimit := int64(MaxLibVersionBytes)
		if budget != nil {
			budget.remainingLibs--
			if budget.remainingBytes < perLibLimit {
				perLibLimit = budget.remainingBytes
			}
		}
		fam, ver, bytesRead := extractEmbeddedLibVersionBounded(f, lib.LibraryKind, perLibLimit, budget)
		_ = f.Close()
		if budget != nil {
			budget.remainingBytes -= bytesRead
			if budget.remainingBytes < 0 {
				budget.remainingBytes = 0
			}
		}
		lib.ForkFamily = fam
		lib.EmbeddedVersion = ver
		if cache != nil && lib.DeviceInode != "" && lib.DeviceInode != "00:00:0" && (fam != "" || ver != "") {
			cache[cacheKey] = libVersionCacheEntry{family: fam, version: ver}
		}
	}
}

func linuxMajor(dev uint64) uint32 {
	return uint32(((dev >> 8) & 0xfff) | ((dev >> 32) &^ 0xfff))
}

func linuxMinor(dev uint64) uint32 {
	return uint32((dev & 0xff) | ((dev >> 12) &^ 0xff))
}

func parseMapsDeviceInode(devIno string) (uint32, uint32, uint64, bool) {
	// Format from ParseProcMapsCryptoLibs: "<hexMaj>:<hexMin>:<decInode>"
	parts := strings.Split(devIno, ":")
	if len(parts) != 3 {
		return 0, 0, 0, false
	}
	maj, err1 := strconv.ParseUint(parts[0], 16, 32)
	min, err2 := strconv.ParseUint(parts[1], 16, 32)
	ino, err3 := strconv.ParseUint(parts[2], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil || ino == 0 {
		return 0, 0, 0, false
	}
	return uint32(maj), uint32(min), ino, true
}

func statMatchesDeviceInode(st os.FileInfo, expectedDevIno string) bool {
	if st == nil || !st.Mode().IsRegular() {
		return false
	}
	wantMaj, wantMin, wantIno, ok := parseMapsDeviceInode(expectedDevIno)
	if !ok {
		return false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys == nil {
		return false
	}
	return linuxMajor(uint64(sys.Dev)) == wantMaj && linuxMinor(uint64(sys.Dev)) == wantMin && sys.Ino == wantIno
}

func openNonBlockRegularMatching(candidatePath, expectedDevIno string) *os.File {
	// O_NONBLOCK ensures hostile FIFOs or device nodes under /proc/<pid>/root can never block open() (Codex P2-6).
	f, err := os.OpenFile(candidatePath, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil
	}
	st, stErr := f.Stat()
	if stErr != nil || !statMatchesDeviceInode(st, expectedDevIno) {
		_ = f.Close()
		return nil
	}
	return f
}

// openVerifiedMappedLibrary opens the exact mapped backing file for a /proc/<pid>/maps entry,
// preferring /proc/<pid>/map_files/ (exact kernel mapping) and otherwise verifying via fstat
// that /proc/<pid>/root/<path> matches the exact device:inode from maps (Codex P2-5).
func openVerifiedMappedLibrary(pidDir string, lib MappedCryptoLib) *os.File {
	// 1. Prefer O(1) direct open via /proc/<pid>/map_files/<addr-range> (avoids 256-entry ReadDir truncation on JVM/Node/browsers).
	mfDir := filepath.Join(pidDir, "map_files")
	if lib.AddrRange != "" && !strings.ContainsAny(lib.AddrRange, "/\\") {
		directPath := filepath.Join(mfDir, lib.AddrRange)
		if f := openNonBlockRegularMatching(directPath, lib.DeviceInode); f != nil {
			return f
		}
	}

	// 2. Fallback: bounded /proc/<pid>/map_files/ scan when direct AddrRange wasn't populated.
	if entries, err := os.ReadDir(mfDir); err == nil {
		limit := len(entries)
		if limit > 256 {
			limit = 256
		}
		want := lib.Path
		if lib.Deleted {
			want = lib.Path + " (deleted)"
		}
		for _, e := range entries[:limit] {
			p := filepath.Join(mfDir, e.Name())
			if tgt, rErr := os.Readlink(p); rErr == nil && tgt == want {
				if f := openNonBlockRegularMatching(p, lib.DeviceInode); f != nil {
					return f
				}
			}
		}
	}

	// 3. Fallback for non-deleted files when map_files is unavailable: open /proc/<pid>/root/<path>
	//    strictly non-blocking and accept ONLY if fstat device:inode matches maps exactly.
	if !lib.Deleted {
		cand := filepath.Join(pidDir, "root", strings.TrimPrefix(filepath.Clean(lib.Path), "/"))
		if f := openNonBlockRegularMatching(cand, lib.DeviceInode); f != nil {
			return f
		}
	}
	return nil
}

// ExtractEmbeddedLibVersion streams up to MaxLibVersionBytes from a mapped shared library
// and extracts its exact embedded library family & version string (OpenSSL, AWS-LC, BoringSSL,
// LibreSSL, GnuTLS, NSS, wolfSSL) using chunked overlap scanning.
func ExtractEmbeddedLibVersion(r io.Reader, libKind string) (string, string) {
	fam, ver, _ := extractEmbeddedLibVersionBounded(r, libKind, MaxLibVersionBytes, nil)
	return fam, ver
}

// extractEmbeddedLibVersionBounded scans up to maxBytes across chunked overlapping windows and settles
// library family/version using global precedence (tongsuo > babassl > aws-lc > boringssl > libressl > gmssl > openhitls > openssl)
// so an earlier OpenSSL compatibility banner inside Tongsuo/AWS-LC/BoringSSL never preempts the true fork banner (Codex P1-10).
func extractEmbeddedLibVersionBounded(r io.Reader, libKind string, maxBytes int64, budget *libScanBudget) (string, string, int64) {
	if r == nil || maxBytes <= 0 {
		return "", "", 0
	}
	const chunkSize = 256 * 1024
	const overlap = 128
	buf := make([]byte, chunkSize+overlap)
	var prevLen int
	var totalRead int64

	candidates := make(map[string]string) // forkFamily -> version (empty string = family marker observed)
	record := func(fam, ver string) {
		if existing, ok := candidates[fam]; !ok || (existing == "" && ver != "") {
			candidates[fam] = ver
		}
	}

	for totalRead < maxBytes {
		if budget != nil && time.Now().After(budget.deadline) {
			budget.exhausted = true
			break
		}
		toRead := chunkSize
		if rem := maxBytes - totalRead; rem < int64(toRead) {
			toRead = int(rem)
		}
		n, err := r.Read(buf[prevLen : prevLen+toRead])
		if n > 0 {
			totalRead += int64(n)
			window := buf[:prevLen+n]

			switch libKind {
			case "libssl", "libcrypto", "libtongsuo":
				if m := tongsuoVerRe.FindSubmatch(window); len(m) == 2 {
					record("tongsuo", string(m[1]))
				} else if bytes.Contains(window, []byte("Tongsuo")) {
					record("tongsuo", "")
				}
				if m := babasslVerRe.FindSubmatch(window); len(m) == 2 {
					record("babassl", string(m[1]))
				} else if bytes.Contains(window, []byte("BabaSSL")) {
					record("babassl", "")
				}
				if m := awslcVerRe.FindSubmatch(window); len(m) == 2 {
					record("aws-lc", string(m[1]))
				} else if bytes.Contains(window, []byte("AWS-LC")) {
					record("aws-lc", "")
				}
				if bytes.Contains(window, []byte("BoringSSL")) {
					record("boringssl", "")
				}
				if m := libresslVerRe.FindSubmatch(window); len(m) == 2 {
					record("libressl", string(m[1]))
				} else if bytes.Contains(window, []byte("LibreSSL ")) {
					record("libressl", "")
				}
				if m := opensslVerRe.FindSubmatch(window); len(m) == 2 {
					record("openssl", string(m[1]))
				}
				// Highest-priority fork with version already confirmed can short-circuit cleanly
				if candidates["tongsuo"] != "" {
					return "tongsuo", candidates["tongsuo"], totalRead
				}
			case "libgmssl":
				record("gmssl", "")
				if m := gmsslVerRe.FindSubmatch(window); len(m) == 2 {
					record("gmssl", string(m[1]))
					return "gmssl", string(m[1]), totalRead
				}
			case "libhitls":
				record("openhitls", "")
				if m := openhitlsVerRe.FindSubmatch(window); len(m) == 2 {
					record("openhitls", string(m[1]))
					return "openhitls", string(m[1]), totalRead
				}
			case "libgnutls":
				record("gnutls", "")
				if m := gnutlsVerRe.FindSubmatch(window); len(m) == 2 {
					return "gnutls", string(m[1]), totalRead
				}
			case "libnss":
				record("nss", "")
				if m := nssVerRe.FindSubmatch(window); len(m) == 2 {
					return "nss", string(m[1]), totalRead
				}
			case "libwolfssl":
				record("wolfssl", "")
				if m := wolfsslVerRe.FindSubmatch(window); len(m) == 2 {
					return "wolfssl", string(m[1]), totalRead
				}
			}

			if len(window) >= overlap {
				copy(buf[:overlap], window[len(window)-overlap:])
				prevLen = overlap
			} else {
				copy(buf[:len(window)], window)
				prevLen = len(window)
			}
		}
		if err != nil {
			break
		}
	}

	// Global precedence settlement (Codex P1-10)
	priority := []string{"tongsuo", "babassl", "aws-lc", "boringssl", "libressl", "gmssl", "openhitls", "gnutls", "nss", "wolfssl", "openssl"}
	for _, fam := range priority {
		if ver, ok := candidates[fam]; ok {
			return fam, ver, totalRead
		}
	}
	if libKind == "libssl" || libKind == "libcrypto" {
		return "openssl", "", totalRead
	}
	return "", "", totalRead
}
