package probe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/updatetls/updatetls/engine/pkg/catalog"
	"github.com/updatetls/updatetls/engine/pkg/host"
	"github.com/updatetls/updatetls/engine/pkg/host/cfgparse"
	"github.com/updatetls/updatetls/engine/pkg/report"
	"github.com/updatetls/updatetls/engine/pkg/tlcp"
	"github.com/updatetls/updatetls/engine/pkg/wire"
)

// Type aliases preserve 100% API compatibility while keeping package dependencies acyclic.
const AuditSchemaVersion = report.AuditSchemaVersion

type AuditCoverage = report.AuditCoverage
type AuditFinding = report.AuditFinding
type HostAuditReport = report.HostAuditReport

const (
	probeConcurrencyLimit = 4
	probePerTargetTimeout = 5 * time.Second
	probeGlobalTimeout    = 30 * time.Second
	maxExecOutputBytes    = 256 * 1024
)

// EngineVersion is overridden at build time via ldflags for tagged releases.
var EngineVersion = "2.19.0"

var trustedBinDirs = []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"}

type ProbeOptions struct {
	OutDir           string
	Overwrite        bool
	Formats          []string      // Optional subset of artifact formats/filenames (empty = all 5 artifacts)
	AutoTargets      bool          // Automatically probe discovered local loopback encrypted services when Targets is empty
	Targets          []string      // Repeatable --target specs (URL or legacy ip:port)
	TargetAddr       string        // Legacy single target field (appended to Targets if non-empty)
	TargetSNI        string        // Legacy --sni (valid only with single bare target)
	AllowNonLoopback bool          // Explicit opt-in to dial non-loopback addresses
	GMCAFile         string        // Optional PEM CA bundle for tlcp:// and gm-tls13:// targets (loaded into memory, never echoed)
	GMSignCertFile   string        // Optional local TLCP SM2 signing certificate PEM for pure-Go static check
	GMEncCertFile    string        // Optional local TLCP SM2 encryption certificate PEM for pure-Go static check
	NoExec           bool          // Disable external read-only helper commands (openssl/ssh/rpm)
	RedactHost       bool          // Redact OS hostname only
	RedactFull       bool          // Redact hostname, IPs, SNIs, cert subjects, user paths across all artifacts
	RedactStrict     bool          // Strict redaction: full + deterministic anonymization of custom systemd units & process names
	Lang             string        // Human-facing report language: "en" (default) | "zh"
	HostSalt         string        // Optional local/org salt for deterministic anonymous AssetIdentity
	HostRoot         string        // Optional read-only mounted host filesystem root (e.g. /host in containers; implies NoExec)
	Policy           string        // Optional explicit policy profile (nist-ir-8547 | cnsa-2.0 | chrome-2027 | gmt-tlcp | gmt-pqc-dual)
	GlobalTimeout    time.Duration // Optional overall active-probe timeout override
	CBOMSpec         string        // CycloneDX specVersion: "1.7" (default) | "1.6"
	ProcRoot         string        // Injectable /proc path for testing (defaults to /proc or <HostRoot>/proc)
	NginxRoot        string        // Injectable nginx config root (defaults to /etc/nginx)
	SSHRoot          string        // Injectable ssh config root (defaults to /etc/ssh)
	CaddyRoot        string        // Injectable caddy config root (defaults to /etc/caddy)
	ApacheRoot       string        // Injectable apache config root (defaults to /etc/apache2 or /etc/httpd)
	HAProxyRoot      string        // Injectable haproxy config root (defaults to /etc/haproxy)
	PostgresDir      string        // Optional explicit PostgreSQL config directory
}

// WriteOfflineArtifacts writes report.json, cbom.cyclonedx.json, report.sarif.json, report.md, and report.html safely.
func WriteOfflineArtifacts(r *HostAuditReport, outDir string) error {
	return report.WriteOfflineArtifacts(r, report.WriteOptions{OutDir: outDir, Overwrite: false, Lang: "en"})
}

func readHostFile(hostRoot *os.Root, absPath string) ([]byte, error) {
	if hostRoot == nil {
		return os.ReadFile(absPath)
	}
	rel := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(absPath)), "/")
	if rel == "" || rel == "." {
		return nil, fmt.Errorf("empty host-relative path")
	}
	f, err := hostRoot.Open(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 1024*1024))
}

// resolveConfinedHostDir verifies that absPath exists inside hostRoot WITHOUT escaping via symlinks (Codex P1-1).
func resolveConfinedHostDir(hostRoot *os.Root, hostRootDir, absPath string, warnings *[]string) (string, bool) {
	if hostRoot == nil {
		if st, err := os.Stat(absPath); err == nil && st.IsDir() {
			return absPath, true
		}
		return "", false
	}
	rel := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(absPath)), "/")
	st, err := hostRoot.Stat(rel)
	if err != nil {
		if _, lErr := hostRoot.Lstat(rel); lErr == nil && warnings != nil {
			*warnings = append(*warnings, fmt.Sprintf("skipped symlink outside --host-root at %s", absPath))
		}
		return "", false
	}
	if !st.IsDir() {
		return "", false
	}
	realRoot, err1 := filepath.EvalSymlinks(hostRootDir)
	joined := filepath.Join(hostRootDir, filepath.FromSlash(rel))
	realTarget, err2 := filepath.EvalSymlinks(joined)
	if err1 != nil || err2 != nil {
		return "", false
	}
	rRel, err3 := filepath.Rel(realRoot, realTarget)
	if err3 != nil || rRel == ".." || strings.HasPrefix(rRel, ".."+string(filepath.Separator)) {
		if warnings != nil {
			*warnings = append(*warnings, fmt.Sprintf("rejected escaping directory symlink at %s", absPath))
		}
		return "", false
	}
	return realTarget, true
}

func readOSPrettyNameAt(hostRoot *os.Root) string {
	if hostRoot == nil && runtime.GOOS == "windows" {
		if info, ok := host.ReadWindowsOSInfo(); ok && info.PrettyName != "" {
			return info.PrettyName
		}
	}
	for _, rel := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		b, err := readHostFile(hostRoot, rel)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"'")
			}
		}
	}
	return runtime.GOOS
}

// readNormalizedDistroAt extracts a normalized "<id>-<major>" (or "<id>-<version>") identifier
// from os-release (e.g., "rocky-9", "rhel-9", "almalinux-9", "debian-13", "ubuntu-24.04") so
// distro-specific backport rules in versionRanges fire accurately during host and --host-root audits.
func readNormalizedDistroAt(hostRoot *os.Root) string {
	if hostRoot == nil && runtime.GOOS == "windows" {
		if info, ok := host.ReadWindowsOSInfo(); ok && info.NormalizedID != "" {
			return info.NormalizedID
		}
	}
	for _, rel := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		b, err := readHostFile(hostRoot, rel)
		if err != nil {
			continue
		}
		var id, ver string
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "ID=") {
				id = strings.ToLower(strings.Trim(strings.TrimPrefix(line, "ID="), "\"'"))
			} else if strings.HasPrefix(line, "VERSION_ID=") {
				ver = strings.Trim(strings.TrimPrefix(line, "VERSION_ID="), "\"'")
			}
		}
		if id == "" {
			continue
		}
		if ver == "" {
			return id
		}
		// Enterprise Linux families use major release in distroMatch (e.g. rocky-9, rhel-9, almalinux-9)
		switch id {
		case "rhel", "rocky", "almalinux", "centos", "ol", "debian", "fedora":
			if dot := strings.IndexByte(ver, '.'); dot > 0 {
				ver = ver[:dot]
			}
		}
		return id + "-" + ver
	}
	return ""
}

func readKernelReleaseAt(hostRoot *os.Root) string {
	b, err := readHostFile(hostRoot, "/proc/sys/kernel/osrelease")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(b))
}

func readMachineIDAt(hostRoot *os.Root) string {
	if hostRoot == nil && runtime.GOOS == "windows" {
		if guid := host.ReadWindowsMachineGUID(); guid != "" {
			return guid
		}
	}
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := readHostFile(hostRoot, p); err == nil {
			if s := strings.TrimSpace(string(b)); s != "" {
				return s
			}
		}
	}
	return ""
}

func stableShortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

// findTrustedBinary resolves a read-only system binary strictly inside trusted OS directories.
// When running as root (euid==0), it additionally enforces root ownership (Uid==0) and rejects
// group/world-writable binaries (Mode&0o022 != 0) to prevent untrusted execution.
func findTrustedBinary(name string, warnings *[]string) (string, bool) {
	for _, dir := range trustedBinDirs {
		cand := filepath.Join(dir, name)
		st, err := os.Stat(cand)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 {
			continue
		}
		if !isTrustedHelperOwnedByRoot(st, cand, warnings) {
			continue
		}
		return cand, true
	}
	return "", false
}

// runTrustedReadOnlyCmd executes a trusted binary with sanitized environment, strict timeout, and bounded output.
func runTrustedReadOnlyCmd(timeout time.Duration, binPath string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath, args...)
	cmd.Env = []string{
		"LC_ALL=C",
		"LANG=C",
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
	}
	var outBuf bytes.Buffer
	lw := &limitedWriter{w: &outBuf, remaining: maxExecOutputBytes}
	cmd.Stdout = lw
	cmd.Stderr = lw
	err := cmd.Run()
	return strings.TrimSpace(outBuf.String()), err
}

type limitedWriter struct {
	w         io.Writer
	remaining int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.remaining <= 0 {
		return len(p), nil
	}
	if len(p) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.w.Write(p)
	l.remaining -= n
	return len(p), err
}

// RunHostAudit performs strictly host-local offline discovery (plus optional explicitly bounded --target handshakes),
// applies structured redaction before persistence, and writes 0600 artifacts via os.OpenRoot.
func RunHostAudit(opts ProbeOptions) (*HostAuditReport, error) {
	rawTargets := append([]string{}, opts.Targets...)
	if strings.TrimSpace(opts.TargetAddr) != "" {
		rawTargets = append(rawTargets, strings.TrimSpace(opts.TargetAddr))
	}

	specs, err := wire.ParseTargets(rawTargets, opts.TargetSNI, opts.AllowNonLoopback)
	if err != nil {
		return nil, err
	}

	var gmCAPEM []byte
	if strings.TrimSpace(opts.GMCAFile) != "" {
		var caErr error
		gmCAPEM, caErr = tlcp.LoadCABundle(strings.TrimSpace(opts.GMCAFile))
		if caErr != nil {
			return nil, fmt.Errorf("%w: %v", wire.ErrInvalidTargetSpec, caErr)
		}
	}

	hostRoot := strings.TrimSpace(opts.HostRoot)
	var hostRootHandle *os.Root
	var earlyWarnings []string
	if hostRoot != "" && hostRoot != "/" {
		hostRoot = filepath.Clean(hostRoot)
		st, stErr := os.Stat(hostRoot)
		if stErr != nil || !st.IsDir() {
			return nil, fmt.Errorf("invalid --host-root %q: must be an existing directory", opts.HostRoot)
		}
		var openErr error
		hostRootHandle, openErr = os.OpenRoot(hostRoot)
		if openErr != nil {
			return nil, fmt.Errorf("failed confining --host-root %q: %w", opts.HostRoot, openErr)
		}
		defer hostRootHandle.Close()
		opts.NoExec = true
		if opts.ProcRoot == "" {
			if procDir, ok := resolveConfinedHostDir(hostRootHandle, hostRoot, "/proc", &earlyWarnings); ok {
				opts.ProcRoot = procDir
			} else {
				opts.ProcRoot = filepath.Join(hostRoot, ".no-proc-mounted")
			}
		}
	} else {
		hostRoot = ""
	}

	hostname := ""
	if hostRootHandle != nil {
		if b, hErr := readHostFile(hostRootHandle, "/etc/hostname"); hErr == nil {
			hostname = strings.TrimSpace(string(b))
		}
	}
	if hostname == "" {
		if h, hErr := os.Hostname(); hErr == nil && h != "" {
			hostname = h
		} else {
			hostname = "unknown-host"
		}
	}

	salt := strings.TrimSpace(opts.HostSalt)
	if salt == "" {
		salt = strings.TrimSpace(os.Getenv("UPDATETLS_HOST_SALT"))
	}

	rep := &HostAuditReport{
		Schema:          AuditSchemaVersion,
		RulesVersion:    RulesVersion,
		ProbeVersion:    EngineVersion,
		ClientProfile:   "go-tls-1.27-hybrid-mlkem+ssh-kexinit+pg-starttls",
		GoRuntime:       runtime.Version(),
		RedactionMode:   "none",
		AssetIdentity:   report.BuildStableAssetIdentity(hostname, readMachineIDAt(hostRootHandle), salt, opts.RedactHost || opts.RedactFull),
		Hostname:        hostname,
		OS:              readOSPrettyNameAt(hostRootHandle),
		Kernel:          readKernelReleaseAt(hostRootHandle),
		Arch:            runtime.GOARCH,
		ScannedAt:       time.Now().UTC().Format(time.RFC3339),
		PrivacyBoundary: "Host-local offline mode: zero telemetry uploaded, zero config edits, zero service reloads. Active --target probes produce normal service connection logs.",
		ListenersFound:  []string{},
		Warnings:        earlyWarnings,
		Findings:        []AuditFinding{},
	}

	// 0. RHEL/Rocky/Alma/Fedora/SUSE crypto-policies & Ubuntu crypto-config backend inspection (pure confined file read, zero exec)
	if pol := host.InspectSystemCryptoPolicy(hostRoot); pol != nil {
		rep.Warnings = append(rep.Warnings, pol.Warnings...)
		polFinding := buildSystemCryptoPolicyFinding(pol)
		rep.Findings = append(rep.Findings, polFinding)
	}

	// 1. Bounded Linux /proc listener + process/maps/ELF discovery
	disc := host.DiscoverListenersAndProcesses(opts.ProcRoot)
	rep.NamespaceNote = disc.NamespaceNote
	if hostRoot != "" {
		note := fmt.Sprintf("Read-only mounted host root active (--host-root %s; external exec disabled).", hostRoot)
		if rep.NamespaceNote != "" {
			rep.NamespaceNote = note + " " + rep.NamespaceNote
		} else {
			rep.NamespaceNote = note
		}
	}
	rep.Warnings = append(rep.Warnings, disc.Warnings...)

	seenDeletedLib := make(map[string]bool)
	seenGoProc := make(map[string]bool)
	seenELFProc := make(map[string]bool)
	for _, l := range disc.Listeners {
		rep.ListenersFound = append(rep.ListenersFound, fmt.Sprintf("%s (%s)", l.Addr, l.Family))
		for _, owner := range l.Owners {
			exeStable := owner.ExePath
			if exeStable == "" {
				exeStable = owner.Comm
			}
			exeHash := stableShortHash(exeStable)

			// Flag unlinked ("(deleted)") crypto libraries honestly using a PID-free stable ID scoped by exe + path/inode (Codex P2-7).
			for _, lib := range owner.CryptoLibs {
				if lib.Deleted {
					libHash := stableShortHash(lib.Path + ":" + lib.DeviceInode)
					key := fmt.Sprintf("deleted-lib-%s-%s-%s", owner.Comm, exeHash, libHash)
					if !seenDeletedLib[key] {
						seenDeletedLib[key] = true
						verLabel := filepath.Base(lib.Path) + " (deleted)"
						if lib.EmbeddedVersion != "" {
							verLabel = fmt.Sprintf("%s %s (%s deleted)", lib.ForkFamily, lib.EmbeddedVersion, filepath.Base(lib.Path))
						}
						unitNote := ""
						if owner.SystemdUnit != "" {
							unitNote = fmt.Sprintf(" unit=%s", owner.SystemdUnit)
						}
						rep.Findings = append(rep.Findings, AuditFinding{
							ID:              sanitizeID(key),
							Category:        "Runtime Memory",
							Name:            fmt.Sprintf("%s Unlinked %s", owner.Comm, lib.LibraryKind),
							Version:         verLabel,
							EvidenceState:   "unknown",
							EvidenceKind:    "binary_capability",
							EvidenceLabel:   "Mapped File Deleted on Disk (Restart Check)",
							Method:          "Linux /proc/<pid>/maps & map_files inspection",
							Source:          lib.Path,
							Confidence:      "high",
							Summary:         fmt.Sprintf("Process %s maps %s marked (deleted); the backing file was unlinked on disk (possible library upgrade while daemon remained running; mapped version=%s).", owner.Comm, lib.Path, verLabel),
							EvidenceDetail:  fmt.Sprintf("pid=%d comm=%s%s path=%s dev_inode=%s deleted=true family=%s embeddedVersion=%s", owner.PID, owner.Comm, unitNote, lib.Path, lib.DeviceInode, lib.ForkFamily, lib.EmbeddedVersion),
							Limitations:     "Unlinked mapping proves the process still holds an older file descriptor in memory; verify service restart requirements and probe the listening socket live.",
							AlgorithmsFound: []string{},
							Remediation:     "Plan a graceful service reload/restart after an OpenSSL/TLS library upgrade, then verify via --target.",
						})
					}
				}
			}
			// Attribute Go listening binaries via debug/buildinfo with PID-free stable ID (exe hash)
			if owner.GoVersion != "" {
				key := fmt.Sprintf("proc-go-%s-%s", owner.Comm, exeHash)
				if !seenGoProc[key] {
					seenGoProc[key] = true
					rep.Findings = append(rep.Findings, buildGoBinaryFinding(key, owner.Comm, owner.ExePath, owner.GoVersion, owner.PID, owner.SystemdUnit))
				}
			}
			// Attribute ELF CryptoHints (BoringSSL/AWS-LC/Rustls), DT_NEEDED, & runtime mapped .so versions (v2.6-v2.8)
			if len(owner.CryptoHints) > 0 || len(owner.DTNeeded) > 0 || len(owner.CryptoLibs) > 0 {
				key := fmt.Sprintf("proc-elf-crypto-%s-%s", owner.Comm, exeHash)
				if !seenELFProc[key] {
					seenELFProc[key] = true
					rep.Findings = append(rep.Findings, buildELFCryptoFinding(key, owner))
				}
			}
		}
	}

	// 1b. Read-only OS package database discovery (pure Go dpkg/apk + trusted read-only rpm)
	hostDistro := readNormalizedDistroAt(hostRootHandle)
	inspectInstalledCryptoPackages(rep, hostRoot, hostDistro, opts.NoExec)

	// 2. Trusted-path, sanitized-env read-only CLI capability checks (unless --no-exec)
	if !opts.NoExec {
		inspectOpenSSLCLI(rep)
		inspectOpenSSHCLI(rep)
	} else {
		rep.Warnings = append(rep.Warnings, "External helper commands (openssl/ssh) disabled via --no-exec.")
	}

	// 3. Traversal-safe os.Root static config inspection (Nginx, OpenSSH, PostgreSQL, Caddy, Apache, HAProxy)
	inspectStaticConfigs(rep, opts, hostRootHandle, hostRoot)

	// 3b. Observational Linux /proc/crypto kernel registrations & Xinchuang read-only host metadata
	// (no CNSA/FIPS or GM/T MiPing certification claim — Codex P0-1 & P1-9)
	isGMPolicy := strings.EqualFold(strings.TrimSpace(opts.Policy), "gmt-tlcp") || strings.EqualFold(strings.TrimSpace(opts.Policy), "gmt-pqc-dual")
	var kcObs *host.KernelCryptoObservation
	if kc := host.InspectKernelCrypto(hostRoot); kc != nil && kc.Provenance != "unavailable" && kc.BlocksParsed > 0 {
		kcObs = kc
		rep.Findings = append(rep.Findings, buildKernelCryptoFinding(kc))
		if len(kc.SM2Drivers)+len(kc.SM3Drivers)+len(kc.SM4Drivers)+len(kc.ZUCDrivers) > 0 || isGMPolicy {
			rep.Findings = append(rep.Findings, buildGMKernelCryptoFinding(kc))
		}
	}
	if xc := host.InspectXinchuangHost(hostRoot); xc != nil && xc.Provenance != "unavailable" {
		hasXCSignal := xc.CPUVendor != "" || len(xc.CPUFlagsGM) > 0 || len(xc.PKCS11Modules) > 0 || len(xc.SDFMiddleware) > 0 || len(xc.PCIAccelerators) > 0
		hasGMKernel := kcObs != nil && (len(kcObs.SM2Drivers)+len(kcObs.SM3Drivers)+len(kcObs.SM4Drivers)+len(kcObs.ZUCDrivers) > 0)
		if hasXCSignal || hasGMKernel || isGMPolicy {
			xInfo := &report.XinchuangHostInfo{
				Provenance:      xc.Provenance,
				CPUVendor:       xc.CPUVendor,
				CPUModel:        xc.CPUModel,
				CPUFlagsGM:      xc.CPUFlagsGM,
				PKCS11Modules:   xc.PKCS11Modules,
				SDFMiddleware:   xc.SDFMiddleware,
				PCIAccelerators: xc.PCIAccelerators,
				Truncated:       xc.Truncated,
				Notes:           append([]string{}, xc.Notes...),
			}
			if kcObs != nil {
				xInfo.GMKernelStatus = kcObs.GMKernelStatus
				xInfo.SM2Drivers = kcObs.SM2Drivers
				xInfo.SM3Drivers = kcObs.SM3Drivers
				xInfo.SM4Drivers = kcObs.SM4Drivers
				xInfo.ZUCDrivers = kcObs.ZUCDrivers
				xInfo.SM4HWAccel = kcObs.SM4HWAccel
				if kcObs.Truncated {
					xInfo.Truncated = true
				}
			}
			rep.Xinchuang = xInfo
			if hasXCSignal {
				rep.Findings = append(rep.Findings, buildXinchuangHardwareFinding(xInfo))
			}
		}
	}

	// 3c. Conservative same-namespace config-vs-mapped-library advisory (never infers from system dpkg/rpm — Codex P1-11)
	appendConfigLibraryMismatchAdvisories(rep, disc)

	// 3c-win. Native Windows Schannel / CNG TLS 1.3 & PQC policy audit (registry-only, zero writes)
	if hostRoot == "" && runtime.GOOS == "windows" {
		appendWindowsSchannelFinding(rep)
	}

	// 3d. Optional pure-Go static SM2 dual-certificate PEM check (--gm-sign-cert / --gm-enc-cert)
	var gmCertRedactTerms []string
	if strings.TrimSpace(opts.GMSignCertFile) != "" || strings.TrimSpace(opts.GMEncCertFile) != "" {
		certFinding, certTerms, certErr := inspectLocalGMCerts(opts.GMSignCertFile, opts.GMEncCertFile, opts.GMCAFile)
		if certErr != nil {
			return nil, fmt.Errorf("%w: %v", wire.ErrInvalidTargetSpec, certErr)
		}
		rep.Findings = append(rep.Findings, certFinding)
		gmCertRedactTerms = append(gmCertRedactTerms, certTerms...)
	}

	// 4. Bounded concurrent active local/explicit --target handshakes
	// When --auto-targets is enabled (default on CLI) and no explicit --target or --host-root was given,
	// safely auto-discover loopback-reachable encrypted listeners so zero-arg `./updatetls probe` produces real Observed Live evidence.
	usedAutoTargets := false
	if len(specs) == 0 && opts.AutoTargets && hostRoot == "" {
		allowFallbackDial := runtime.GOOS != "linux" && runtime.GOOS != "windows" && opts.ProcRoot == ""
		allowDualStackProbe := opts.ProcRoot == ""
		autoRaw, autoWarns := discoverAutoLoopbackTargetsWithOptions(disc.Listeners, allowFallbackDial, allowDualStackProbe)
		rep.Warnings = append(rep.Warnings, autoWarns...)
		if len(autoRaw) > 0 {
			autoSpecs, aErr := wire.ParseTargets(autoRaw, "", false)
			if aErr == nil {
				specs = autoSpecs
				usedAutoTargets = true
			} else {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("auto-targets discovery skipped due to target parse error: %v", aErr))
			}
		}
	}
	if usedAutoTargets {
		rep.PrivacyBoundary = "Host-local offline mode: zero external telemetry uploaded, zero config edits, zero service reloads. Auto-discovered loopback (--auto-targets) handshakes connect to 127.0.0.1/[::1] local listeners and produce normal local connection logs (pass --auto-targets=false for zero local socket connections)."
	}
	// Dynamic global timeout ensures up to MaxProbeTargets (32) all get a fair dial budget unless overridden.
	if len(specs) > 0 {
		timeout := opts.GlobalTimeout
		if timeout <= 0 {
			rounds := (len(specs) + probeConcurrencyLimit - 1) / probeConcurrencyLimit
			computed := time.Duration(rounds)*probePerTargetTimeout + 5*time.Second
			timeout = probeGlobalTimeout
			if computed > timeout {
				timeout = computed
			}
		}
		globalCtx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		activeFindings, gmCertTerms := runBoundedTargetProbes(globalCtx, specs, gmCAPEM)
		rep.Findings = append(rep.Findings, activeFindings...)
		gmCertRedactTerms = append(gmCertRedactTerms, gmCertTerms...)
	}

	// 5. Explicit Docker boundary disclosure
	rep.Findings = append(rep.Findings, AuditFinding{
		ID:              "docker-containers",
		Category:        "Container",
		Name:            "Docker / Container Runtime",
		Version:         "Skipped by default",
		EvidenceState:   "unknown",
		EvidenceKind:    "unknown",
		EvidenceLabel:   "Not Inspected (Least-Privilege Default)",
		Method:          "Skipped (no docker.sock access)",
		Source:          "N/A",
		Confidence:      "low",
		Summary:         "Docker socket inspection is disabled by default to preserve strict least-privilege execution.",
		EvidenceDetail:  "docker.sock not accessed",
		Limitations:     "Containers in separate mount/network namespaces may ship older OpenSSL 3.0 libraries even when the host runs OpenSSL 3.5+.",
		AlgorithmsFound: []string{},
		Remediation:     "Audit container base images in CI (e.g., migrate Debian bookworm to trixie) or probe exposed container loopback ports explicitly via --target.",
	})

	rep.RecomputeCoverage()
	rep.PopulateEvidenceModels()
	if opts.Policy != "" {
		if err := report.ApplyPolicy(rep, opts.Policy); err != nil {
			return nil, err
		}
	}
	if report.ShouldBuildMiPing(rep, opts.Policy) {
		rep.MiPing = report.BuildMiPingAssessment(rep)
	}

	// 6. Apply structured redaction BEFORE persistence or stdout emission
	// Collect BOTH explicit SNIs AND non-loopback target hostnames (Pi P1-1) so internal DNS targets never leak!
	var redactionTerms []string
	seenTerm := make(map[string]bool)
	addTerm := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || seenTerm[v] {
			return
		}
		if strings.EqualFold(v, "localhost") {
			return
		}
		if _, ipErr := netip.ParseAddr(v); ipErr == nil {
			return // IP literals are handled by IP redaction map
		}
		seenTerm[v] = true
		redactionTerms = append(redactionTerms, v)
	}
	for _, sp := range specs {
		addTerm(sp.SNI)
		addTerm(sp.Host)
	}
	if opts.RedactStrict || opts.RedactFull {
		redactMode := "full"
		if opts.RedactStrict {
			redactMode = "strict"
		}
		report.ApplyRedaction(rep, redactMode, redactionTerms)
		// Scrub GM/T certificate subject/issuer literals with [REDACTED-CERT] across all rendered fields (Codex P1-8)
		sort.SliceStable(gmCertRedactTerms, func(i, j int) bool {
			return len(gmCertRedactTerms[i]) > len(gmCertRedactTerms[j])
		})
		for _, ct := range gmCertRedactTerms {
			ct = strings.TrimSpace(ct)
			if ct == "" {
				continue
			}
			for i := range rep.Findings {
				f := &rep.Findings[i]
				f.Name = strings.ReplaceAll(f.Name, ct, "[REDACTED-CERT]")
				f.Summary = strings.ReplaceAll(f.Summary, ct, "[REDACTED-CERT]")
				f.EvidenceDetail = strings.ReplaceAll(f.EvidenceDetail, ct, "[REDACTED-CERT]")
				f.Limitations = strings.ReplaceAll(f.Limitations, ct, "[REDACTED-CERT]")
				if f.EvidenceModel != nil {
					f.EvidenceModel.Asset.Product = strings.ReplaceAll(f.EvidenceModel.Asset.Product, ct, "[REDACTED-CERT]")
				}
			}
			if rep.MiPing != nil {
				for i := range rep.MiPing.Controls {
					c := &rep.MiPing.Controls[i]
					c.Summary = strings.ReplaceAll(c.Summary, ct, "[REDACTED-CERT]")
					c.GapReason = strings.ReplaceAll(c.GapReason, ct, "[REDACTED-CERT]")
				}
			}
		}
	} else if opts.RedactHost {
		report.ApplyRedaction(rep, "host", nil)
	}

	// 7. Write 0600 artifacts atomically inside os.OpenRoot when OutDir is provided
	if opts.OutDir != "" {
		if err := report.WriteOfflineArtifacts(rep, report.WriteOptions{
			OutDir:    opts.OutDir,
			Overwrite: opts.Overwrite,
			CBOMSpec:  opts.CBOMSpec,
			Formats:   opts.Formats,
			Lang:      report.NormalizeLang(opts.Lang),
		}); err != nil {
			return rep, err
		}
	}
	return rep, nil
}

// discoverAutoLoopbackTargets maps discovered wildcard or loopback LISTEN sockets on standard
// encrypted service ports to strictly loopback target URLs (deduplicated per port).
func discoverAutoLoopbackTargets(listeners []host.ListenerEntry, allowFallbackDial bool) []string {
	out, _ := discoverAutoLoopbackTargetsWithWarnings(listeners, allowFallbackDial)
	return out
}

func discoverAutoLoopbackTargetsWithWarnings(listeners []host.ListenerEntry, allowFallbackDial bool) ([]string, []string) {
	return discoverAutoLoopbackTargetsWithOptions(listeners, allowFallbackDial, allowFallbackDial)
}

func discoverAutoLoopbackTargetsWithOptions(listeners []host.ListenerEntry, allowFallbackDial, allowDualStackIPv4Check bool) ([]string, []string) {
	const maxAutoTargets = 10
	type portCandidate struct {
		ipv4Host string
		ipv6Host string
	}
	byPort := make(map[int]*portCandidate)
	var warnings []string
	recordPort := func(port int, dialHost string, isV6 bool) {
		c, ok := byPort[port]
		if !ok {
			c = &portCandidate{}
			byPort[port] = c
		}
		if isV6 {
			if c.ipv6Host == "" {
				c.ipv6Host = dialHost
			}
		} else {
			if c.ipv4Host == "" {
				c.ipv4Host = dialHost
			}
		}
	}

	for _, l := range listeners {
		if _, ok := autoTargetURLForPort(l.Port, "127.0.0.1"); !ok {
			continue
		}
		if l.Wildcard {
			if l.Family == "tcp6" && !l.IPv4Mapped {
				recordPort(l.Port, "[::1]", true)
			} else {
				recordPort(l.Port, "127.0.0.1", false)
			}
			continue
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(l.IP))
		if err != nil {
			continue
		}
		unmapped := addr.Unmap()
		if !unmapped.IsLoopback() {
			continue
		}
		if unmapped.Is6() {
			recordPort(l.Port, "["+unmapped.String()+"]", true)
		} else {
			recordPort(l.Port, unmapped.String(), false)
		}
	}

	if len(byPort) == 0 && allowFallbackDial {
		for _, port := range []int{22, 443, 8443, 5432, 3306} {
			conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 100*time.Millisecond)
			if err == nil {
				_ = conn.Close()
				recordPort(port, "127.0.0.1", false)
			}
		}
	}

	if len(byPort) == 0 {
		return nil, warnings
	}

	orderedPorts := []int{443, 8443, 22, 5432, 3306, 6380, 465, 587, 993, 143}
	out := make([]string, 0, len(byPort))
	var skipped []string
	for _, port := range orderedPorts {
		c, ok := byPort[port]
		if !ok {
			continue
		}
		dialHost := c.ipv4Host
		if dialHost == "" {
			// On Linux, dual-stack wildcard tcp6 sockets ([::]:port with IPV6_V6ONLY=0, e.g. Caddy/Go)
			// also accept IPv4 loopback. Prefer 127.0.0.1 when reachable so IPv4-bound SNI/host rules match.
			if c.ipv6Host == "[::1]" && allowDualStackIPv4Check {
				if conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 50*time.Millisecond); err == nil {
					_ = conn.Close()
					dialHost = "127.0.0.1"
				}
			}
			if dialHost == "" {
				dialHost = c.ipv6Host
			}
		}
		if dialHost == "" {
			continue
		}
		if u, ok := autoTargetURLForPort(port, dialHost); ok {
			if len(out) >= maxAutoTargets {
				skipped = append(skipped, strconv.Itoa(port))
				continue
			}
			out = append(out, u)
		}
	}
	if len(skipped) > 0 {
		warnings = append(warnings, fmt.Sprintf("auto-targets capped at %d loopback ports; skipped ports: %s", maxAutoTargets, strings.Join(skipped, ",")))
	}
	return out, warnings
}

func autoTargetURLForPort(port int, dialHost string) (string, bool) {
	switch port {
	case 22:
		return fmt.Sprintf("ssh://%s:22", dialHost), true
	case 443:
		return fmt.Sprintf("https://%s:443", dialHost), true
	case 8443:
		return fmt.Sprintf("https://%s:8443", dialHost), true
	case 5432:
		return fmt.Sprintf("postgres://%s:5432?mode=auto", dialHost), true
	case 3306:
		return fmt.Sprintf("mysql://%s:3306", dialHost), true
	case 6380:
		return fmt.Sprintf("rediss://%s:6380", dialHost), true
	case 465:
		return fmt.Sprintf("tls://%s:465", dialHost), true
	case 587:
		return fmt.Sprintf("smtp://%s:587", dialHost), true
	case 993:
		return fmt.Sprintf("tls://%s:993", dialHost), true
	case 143:
		return fmt.Sprintf("imap://%s:143", dialHost), true
	default:
		return "", false
	}
}

func buildSystemCryptoPolicyFinding(pol *host.SystemCryptoPolicyResult) AuditFinding {
	algs := append([]string{}, pol.OpenSSLPQCGroups...)
	for _, s := range pol.OpenSSLPQCSigAlgs {
		algs = append(algs, s)
	}
	for _, k := range pol.SSHPQCKex {
		algs = append(algs, k)
	}
	if algs == nil {
		algs = []string{}
	}

	details := []string{
		"framework=" + pol.Framework,
		"policy=" + pol.ActivePolicy,
		"opensslTlsState=" + pol.OpenSSLTLSState,
	}
	if len(pol.OpenSSLPQCGroups) > 0 {
		details = append(details, "opensslPqcGroups="+strings.Join(pol.OpenSSLPQCGroups, ","))
	}
	if len(pol.SSHPQCKex) > 0 {
		details = append(details, "sshPqcKex="+strings.Join(pol.SSHPQCKex, ","))
	}

	state := "configured"
	label := "Policy: " + pol.ActivePolicy
	summary := fmt.Sprintf("Host system-wide %s is set to %s (OpenSSL backend TLS groups unspecified; delegates to library default).", pol.Framework, pol.ActivePolicy)
	remediation := "Verify whether active policy and dynamically linked libraries negotiate X25519MLKEM768 using --target."
	activationStatus := "unknown"

	switch pol.OpenSSLTLSState {
	case "pqc_enabled":
		state = "configured"
		activationStatus = "enabled"
		label = fmt.Sprintf("Policy Enables PQC TLS (%s)", pol.ActivePolicy)
		summary = fmt.Sprintf("Host %s (%s) explicitly enables PQC TLS groups (%s) in opensslcnf.config.", pol.Framework, pol.ActivePolicy, strings.Join(pol.OpenSSLPQCGroups, ", "))
		remediation = "Verify live service handshakes with --target to confirm services respect the system crypto policy."
	case "classical_pinned":
		state = "classical_only"
		activationStatus = "disabled"
		label = fmt.Sprintf("Policy Disables OpenSSL PQC (%s)", pol.ActivePolicy)
		summary = fmt.Sprintf("Host %s is set to %s, and /etc/crypto-policies/back-ends/opensslcnf.config pins classical-only Groups (zero ML-KEM groups). Even if OpenSSL 3.5+ is installed (e.g. RHEL/Rocky 9 backports), dynamically linked services inherit classical-only defaults unless overridden.", pol.Framework, pol.ActivePolicy)
		remediation = "On RHEL/Rocky/AlmaLinux 9 with OpenSSL 3.5+, test enabling the PQ subpolicy (`update-crypto-policies --set DEFAULT:PQ`) or configure explicit ML-KEM groups per service, then verify with --target."
	}

	f := AuditFinding{
		ID:              "system-crypto-policy",
		Category:        "System Policy",
		Name:            "System Crypto Policy",
		Version:         pol.ActivePolicy,
		EvidenceState:   state,
		EvidenceKind:    "configured",
		EvidenceLabel:   label,
		Method:          "Confined file inspection of " + pol.SourcePath + " and back-ends/*.config",
		Source:          pol.SourcePath,
		Confidence:      "high",
		Summary:         summary,
		EvidenceDetail:  strings.Join(details, " · "),
		Limitations:     "System crypto policies apply primarily to dynamically linked system crypto libraries, not statically bundled Go/Rust/BoringSSL services.",
		AlgorithmsFound: algs,
		Remediation:     remediation,
	}
	em := report.DeriveEvidenceModel(&f)
	em.Asset.Type = "system_policy"
	em.Asset.Product = pol.Framework
	em.Asset.Runtime = pol.ActivePolicy
	em.Activation.Status = activationStatus
	f.EvidenceModel = em
	return f
}

func buildGoBinaryFinding(id, comm, exePath, goVer string, pid int, systemdUnit string) AuditFinding {
	state := "unknown"
	label := "Go Binary (Version Unparsed)"
	summary := fmt.Sprintf("Listening binary %s includes Go buildinfo (%s).", comm, goVer)
	algs := []string{}
	capStatus := "unknown"
	if strings.HasPrefix(goVer, "go1.") {
		parts := strings.Split(strings.TrimPrefix(goVer, "go1."), ".")
		if minor, err := strconv.Atoi(parts[0]); err == nil {
			if minor >= 24 {
				state = "capable"
				capStatus = "inferred"
				label = "Toolchain Capable (Go >= 1.24 · Activation Unknown)"
				summary = fmt.Sprintf("Listening binary %s was compiled with %s, whose stdlib crypto/tls supports X25519MLKEM768 by default (runtime activation unverified).", comm, goVer)
				algs = []string{"X25519MLKEM768"}
			} else {
				// Do NOT assert classical_only from toolchain alone: third-party crypto libs (e.g. circl) could exist!
				state = "unknown"
				capStatus = "inferred"
				label = "Stdlib Predates Go 1.24 ML-KEM (Verify Live)"
				summary = fmt.Sprintf("Listening binary %s was compiled with %s (stdlib predates Go 1.24 native ML-KEM); runtime TLS posture requires live probing.", comm, goVer)
			}
		}
	}
	detail := fmt.Sprintf("exe=%s build=%s pid=%d", exePath, goVer, pid)
	if systemdUnit != "" {
		detail += " unit=" + systemdUnit
	}
	f := AuditFinding{
		ID:              sanitizeID(id),
		Category:        "Listening Binary",
		Name:            fmt.Sprintf("Go Service (%s)", comm),
		Version:         goVer,
		EvidenceState:   state,
		EvidenceKind:    "binary_capability",
		EvidenceLabel:   label,
		Method:          "Go debug/buildinfo on /proc/<pid>/exe",
		Source:          exePath,
		Confidence:      "high",
		Summary:         summary,
		EvidenceDetail:  detail,
		Limitations:     "Embedded Go buildinfo proves compiler toolchain version only — NOT that the app serves TLS, uses stdlib crypto/tls, or has not disabled ML-KEM.",
		AlgorithmsFound: algs,
		Remediation:     "Confirm live negotiation against the listening address using --target.",
	}
	em := report.DeriveEvidenceModel(&f)
	em.Asset.Type = "process"
	em.Asset.Product = comm
	em.Asset.Runtime = goVer
	if systemdUnit != "" {
		em.Asset.ServiceID = systemdUnit
	}
	em.Capability.Status = capStatus
	em.Capability.Scope = "toolchain"
	em.Activation.Status = "unknown"
	em.Verification.Status = "not_tested"
	em.PolicyResult = "unknown"
	f.EvidenceModel = em
	return f
}

func buildELFCryptoFinding(id string, owner host.ProcessOwner) AuditFinding {
	details := []string{fmt.Sprintf("pid=%d", owner.PID)}
	if owner.SystemdUnit != "" {
		details = append(details, "unit="+owner.SystemdUnit)
	}
	if len(owner.DTNeeded) > 0 {
		details = append(details, "dt_needed="+strings.Join(owner.DTNeeded, ","))
	}
	if len(owner.CryptoHints) > 0 {
		details = append(details, "hints="+strings.Join(owner.CryptoHints, "; "))
	}

	var mappedSummaries []string
	mappedCapable := false
	mappedPrePQC := ""
	for _, lib := range owner.CryptoLibs {
		if lib.EmbeddedVersion != "" {
			tag := fmt.Sprintf("%s %s", lib.ForkFamily, lib.EmbeddedVersion)
			if lib.Deleted {
				tag += " (deleted)"
			}
			mappedSummaries = append(mappedSummaries, tag)
			if (lib.ForkFamily == "openssl" && semverAtLeast(lib.EmbeddedVersion, 3, 5, 0)) ||
				(lib.ForkFamily == "gnutls" && semverAtLeast(lib.EmbeddedVersion, 3, 8, 10)) ||
				(lib.ForkFamily == "nss" && semverAtLeast(lib.EmbeddedVersion, 3, 112, 0)) {
				mappedCapable = true
			} else if lib.ForkFamily == "openssl" && mappedPrePQC == "" {
				mappedPrePQC = tag
			}
		} else if lib.ForkFamily != "" {
			mappedSummaries = append(mappedSummaries, lib.ForkFamily+" ("+filepath.Base(lib.Path)+")")
		}
	}
	if len(mappedSummaries) > 0 {
		details = append(details, "mapped="+strings.Join(mappedSummaries, ","))
	}

	state := "unknown"
	label := "Linked Crypto Library Observed (Verify Live)"
	algs := []string{}
	capStatus := "unknown"
	joinedHints := strings.ToLower(strings.Join(owner.CryptoHints, " "))
	staticOpenSSLVer, staticOpenSSLPQC := extractStaticOpenSSLHint(owner.CryptoHints)

	switch {
	case mappedCapable:
		state = "capable"
		capStatus = "supported"
		label = "Runtime Mapped PQC-Capable Library (Activation Unknown)"
		algs = []string{"X25519MLKEM768"}
	case staticOpenSSLVer != "" && staticOpenSSLPQC:
		state = "capable"
		capStatus = "inferred"
		label = fmt.Sprintf("Static Embedded OpenSSL %s (ML-KEM Capable · Activation Unknown)", staticOpenSSLVer)
		algs = []string{"X25519MLKEM768", "ML-KEM"}
	case strings.Contains(joinedHints, "aws-lc-with-mlkem") || strings.Contains(joinedHints, "boringssl-with-mlkem") || strings.Contains(joinedHints, "rustls-aws-lc-rs"):
		state = "capable"
		capStatus = "inferred"
		label = "Inferred Bundled PQC Crypto (Static Binary Markers)"
		algs = []string{"X25519MLKEM768"}
	case strings.Contains(joinedHints, "tongsuo-with-sm2-mlkem"):
		state = "capable"
		capStatus = "inferred"
		label = "Inferred Bundled Tongsuo SM2+ML-KEM (Static Binary Markers)"
		algs = []string{"curveSM2MLKEM768"}
	case staticOpenSSLVer != "" && !staticOpenSSLPQC:
		state = "unknown"
		capStatus = "inferred"
		label = fmt.Sprintf("Static Embedded OpenSSL %s (< 3.5 Native ML-KEM · Verify Live)", staticOpenSSLVer)
	case mappedPrePQC != "":
		state = "unknown"
		capStatus = "inferred"
		label = fmt.Sprintf("Runtime Mapped %s (< 3.5 Native ML-KEM · Verify Live)", mappedPrePQC)
	case strings.Contains(joinedHints, "rustls-ring"):
		// Conservative: ring lacks ML-KEM, but static markers cannot exclude hybrid provider/external TLS termination
		state = "unknown"
		capStatus = "inferred"
		label = "Inferred Rustls + ring (Likely Classical · Verify Live)"
	case strings.Contains(joinedHints, "static_aws_lc") || strings.Contains(joinedHints, "aws-lc-bundled"):
		state = "unknown"
		capStatus = "inferred"
		label = "Bundled AWS-LC Detected (Version/ML-KEM Unverified · Verify Live)"
	case strings.Contains(joinedHints, "boringssl-bundled") || strings.Contains(joinedHints, "static_boringssl"):
		state = "unknown"
		capStatus = "inferred"
		label = "Bundled BoringSSL Detected (Version Unverified)"
	case strings.Contains(joinedHints, "static_rustls"):
		state = "unknown"
		capStatus = "inferred"
		label = "Bundled Rustls Detected (Crypto Provider Unverified · Verify Live)"
	case strings.Contains(joinedHints, "imports_openssl3_dll"):
		state = "unknown"
		capStatus = "inferred"
		label = "Imports OpenSSL 3.x DLL (Verify Version >= 3.5 Live)"
	case strings.Contains(joinedHints, "imports_legacy_openssl_dll"):
		state = "classical_only"
		capStatus = "unsupported"
		label = "Imports Legacy OpenSSL 1.1.x DLL (No Native ML-KEM)"
	}

	verParts := append(append(append([]string{}, mappedSummaries...), owner.DTNeeded...), owner.CryptoHints...)
	findingName := fmt.Sprintf("ELF Crypto Attribution (%s)", owner.Comm)
	findingMethod := "ELF DT_NEEDED, /proc/<pid>/maps embedded library version & .rodata marker inspection"
	findingLimitations := "ELF and mapped library versions cannot prove whether ML-KEM is enabled in service config or permitted by system crypto-policies."
	if runtime.GOOS == "windows" || strings.Contains(joinedHints, "kernel_http_sys_schannel") || strings.HasSuffix(strings.ToLower(owner.ExePath), ".exe") {
		findingName = fmt.Sprintf("PE / Schannel Crypto Attribution (%s)", owner.Comm)
		findingMethod = "Windows PE import table / kernel HTTP.sys Schannel inspection"
		findingLimitations = "PE and kernel Schannel metadata cannot prove whether ML-KEM is enabled in TLS curve policy or negotiated live."
	}
	f := AuditFinding{
		ID:              sanitizeID(id),
		Category:        "Listening Binary",
		Name:            findingName,
		Version:         strings.Join(verParts, " | "),
		EvidenceState:   state,
		EvidenceKind:    "binary_capability",
		EvidenceLabel:   label,
		Method:          findingMethod,
		Source:          owner.ExePath,
		Confidence:      "medium",
		Summary:         fmt.Sprintf("Listening process %s links/maps cryptographic stack metadata (%s). Library capability does not prove runtime activation or system policy allowance.", owner.Comm, strings.Join(details, " ")),
		EvidenceDetail:  strings.Join(details, " "),
		Limitations:     findingLimitations,
		AlgorithmsFound: algs,
		Remediation:     "Verify actual listening port handshake with `updatetls probe --target`.",
	}
	em := report.DeriveEvidenceModel(&f)
	em.Asset.Type = "process"
	em.Asset.Product = owner.Comm
	if owner.SystemdUnit != "" {
		em.Asset.ServiceID = owner.SystemdUnit
	}
	em.Capability.Status = capStatus
	em.Capability.Scope = "library"
	em.Activation.Status = "unknown"
	em.Verification.Status = "not_tested"
	em.PolicyResult = "unknown"
	f.EvidenceModel = em
	return f
}

func extractStaticOpenSSLHint(hints []string) (version string, pqcCapable bool) {
	for _, h := range hints {
		for _, prefix := range []struct {
			tag string
			pqc bool
		}{
			{"hint:openssl-static-with-mlkem:", true},
			{"hint:openssl-static-pre35:", false},
		} {
			if strings.HasPrefix(h, prefix.tag) {
				rest := strings.TrimPrefix(h, prefix.tag)
				if sp := strings.IndexByte(rest, ' '); sp > 0 {
					rest = rest[:sp]
				}
				return strings.TrimSpace(rest), prefix.pqc
			}
		}
		if strings.HasPrefix(h, "static_openssl:") {
			ver := strings.TrimSpace(strings.TrimPrefix(h, "static_openssl:"))
			if sp := strings.IndexByte(ver, ' '); sp > 0 {
				ver = ver[:sp]
			}
			if ver != "" {
				return ver, semverAtLeast(ver, 3, 5, 0)
			}
		}
	}
	return "", false
}

func semverAtLeast(v string, wantMaj, wantMin, wantPatch int) bool {
	clean := strings.TrimLeft(strings.TrimSpace(v), "v")
	parts := strings.Split(clean, ".")
	parseNum := func(s string) int {
		digits := ""
		for _, r := range s {
			if r >= '0' && r <= '9' {
				digits += string(r)
			} else {
				break
			}
		}
		n, _ := strconv.Atoi(digits)
		return n
	}
	var maj, min, pat int
	if len(parts) > 0 {
		maj = parseNum(parts[0])
	}
	if len(parts) > 1 {
		min = parseNum(parts[1])
	}
	if len(parts) > 2 {
		pat = parseNum(parts[2])
	}
	if maj != wantMaj {
		return maj > wantMaj
	}
	if min != wantMin {
		return min > wantMin
	}
	return pat >= wantPatch
}

func inspectInstalledCryptoPackages(rep *HostAuditReport, hostRoot, hostDistro string, noExec bool) {
	pkgs := host.DiscoverLocalPureGoPackagesAt(hostRoot)
	if len(pkgs) == 0 && !noExec && hostRoot == "" {
		if rpmPath, ok := findTrustedBinary("rpm", &rep.Warnings); ok {
			if out, err := runTrustedReadOnlyCmd(4*time.Second, rpmPath, "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"); err == nil && out != "" {
				pkgs = host.ParseRPMQueryOutput(out)
			}
		}
	}
	for _, pkg := range pkgs {
		state := "unknown"
		label := fmt.Sprintf("Installed Package (%s)", pkg.Ecosystem)
		algs := []string{}
		capStatus := "unknown"
		ruleRef := ""

		// Single source of truth: evaluate package thresholds from embedded data/pqc-matrix.json versionRanges!
		if v := catalog.EvaluateVersion(catalog.VersionEvalRequest{
			Product:   pkg.Name,
			Version:   pkg.Version,
			Distro:    hostDistro,
			Ecosystem: pkg.Ecosystem,
		}); v.Matched {
			state = v.EvidenceState
			capStatus = v.CapabilityStatus
			label = v.Label
			algs = v.Algorithms
			ruleRef = v.MatchedRuleID
		}

		detail := fmt.Sprintf("ecosystem=%s package=%s version=%s", pkg.Ecosystem, pkg.Name, pkg.Version)
		if ruleRef != "" {
			detail += " rule=" + ruleRef
		}

		f := AuditFinding{
			ID:              sanitizeID(fmt.Sprintf("pkg-%s-%s", pkg.Ecosystem, pkg.Name)),
			Category:        "Installed Package",
			Name:            fmt.Sprintf("Package %s (%s)", pkg.Name, pkg.Ecosystem),
			Version:         pkg.Version,
			EvidenceState:   state,
			EvidenceKind:    "package_db",
			EvidenceLabel:   label,
			Method:          fmt.Sprintf("Read-only %s package database inspection", pkg.Ecosystem),
			Source:          pkg.Source,
			Confidence:      "high",
			Summary:         fmt.Sprintf("OS %s package database records %s version %s. Installed package version does not guarantee running daemons were restarted or have PQC enabled.", pkg.Ecosystem, pkg.Name, pkg.Version),
			EvidenceDetail:  detail,
			Limitations:     "Package database reflects installed files on disk; running services may still map older libraries or restrict curves via config/crypto-policies.",
			AlgorithmsFound: algs,
			Remediation:     "Cross-check running daemons and verify live negotiation with `updatetls probe --target`.",
		}
		em := report.DeriveEvidenceModel(&f)
		em.Asset.Type = "package"
		em.Asset.Product = pkg.Name
		em.Asset.Runtime = pkg.Version
		em.Capability.Status = capStatus
		em.Capability.Scope = "package"
		em.Activation.Status = "unknown"
		em.Verification.Status = "not_tested"
		f.EvidenceModel = em
		rep.Findings = append(rep.Findings, f)
	}
}

func inspectOpenSSLCLI(rep *HostAuditReport) {
	osslPath, ok := findTrustedBinary("openssl", &rep.Warnings)
	if !ok {
		return
	}
	verOut, verErr := runTrustedReadOnlyCmd(2*time.Second, osslPath, "version")
	if verErr != nil || verOut == "" {
		rep.Findings = append(rep.Findings, AuditFinding{
			ID:              "openssl-cli",
			Category:        "System Crypto",
			Name:            "System OpenSSL CLI",
			Version:         "unknown",
			EvidenceState:   "unknown",
			EvidenceKind:    "unknown",
			EvidenceLabel:   "Query Failed",
			Method:          "openssl version (trusted path)",
			Source:          osslPath,
			Confidence:      "low",
			Summary:         "Failed to query OpenSSL CLI version within safety bounds.",
			EvidenceDetail:  fmt.Sprintf("err=%v", verErr),
			Limitations:     "CLI query failure does not prove absence of PQC-capable TLS libraries in running services.",
			AlgorithmsFound: []string{},
			Remediation:     "Inspect `openssl version` manually or probe live listeners via --target.",
		})
		return
	}

	kemOut, kemErr := runTrustedReadOnlyCmd(2*time.Second, osslPath, "list", "-kem-algorithms")
	if kemErr != nil {
		// OpenSSL 1.1.1 does not support `list -kem-algorithms`; distinguish 1.1.1 vs generic command error
		if strings.HasPrefix(verOut, "OpenSSL 1.") {
			rep.Findings = append(rep.Findings, AuditFinding{
				ID:              "openssl-cli",
				Category:        "System Crypto",
				Name:            "System OpenSSL CLI",
				Version:         verOut,
				EvidenceState:   "classical_only",
				EvidenceKind:    "binary_capability",
				EvidenceLabel:   "Legacy OpenSSL 1.x (No Native ML-KEM)",
				Method:          "openssl version (trusted path)",
				Source:          osslPath,
				Confidence:      "high",
				Summary:         "System OpenSSL is 1.x (predates OpenSSL 3.5 native FIPS 203 ML-KEM).",
				EvidenceDetail:  verOut,
				Limitations:     "Static Go/Caddy/BoringSSL daemons on this host do not depend on system OpenSSL.",
				AlgorithmsFound: []string{},
				Remediation:     "Upgrade OS to OpenSSL 3.5+ or terminate TLS with a Go 1.24+/1.27 proxy (e.g. Caddy 2.10+).",
			})
		} else {
			rep.Findings = append(rep.Findings, AuditFinding{
				ID:              "openssl-cli",
				Category:        "System Crypto",
				Name:            "System OpenSSL CLI",
				Version:         verOut,
				EvidenceState:   "unknown",
				EvidenceKind:    "unknown",
				EvidenceLabel:   "Provider Query Failed",
				Method:          "openssl list -kem-algorithms",
				Source:          osslPath,
				Confidence:      "low",
				Summary:         "OpenSSL CLI returned an error when enumerating KEM providers.",
				EvidenceDetail:  fmt.Sprintf("%s (err=%v)", verOut, kemErr),
				Limitations:     "Provider enumeration failed; could not confirm or rule out ML-KEM providers.",
				AlgorithmsFound: []string{},
				Remediation:     "Run `openssl list -kem-algorithms` manually and verify live endpoints via --target.",
			})
		}
		return
	}

	var foundAlgs []string
	upKem := strings.ToUpper(kemOut)
	for _, candidate := range []string{"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768", "SECP256R1MLKEM768", "SECP384R1MLKEM1024"} {
		if strings.Contains(upKem, candidate) {
			foundAlgs = append(foundAlgs, candidate)
		}
	}
	if len(foundAlgs) > 0 {
		rep.Findings = append(rep.Findings, AuditFinding{
			ID:              "openssl-cli",
			Category:        "System Crypto",
			Name:            "System OpenSSL CLI",
			Version:         verOut,
			EvidenceState:   "capable",
			EvidenceKind:    "binary_capability",
			EvidenceLabel:   "Library Capable (Verify Daemons)",
			Method:          "openssl list -kem-algorithms",
			Source:          osslPath,
			Confidence:      "high",
			Summary:         "System OpenSSL default provider lists FIPS 203 ML-KEM algorithms.",
			EvidenceDetail:  fmt.Sprintf("%s | found=%s", verOut, strings.Join(foundAlgs, ",")),
			Limitations:     "CLI provider availability does not prove running daemons link this library or negotiate ML-KEM.",
			AlgorithmsFound: foundAlgs,
			Remediation:     "Verify actual running listeners using --target.",
		})
	} else {
		rep.Findings = append(rep.Findings, AuditFinding{
			ID:              "openssl-cli",
			Category:        "System Crypto",
			Name:            "System OpenSSL CLI",
			Version:         verOut,
			EvidenceState:   "classical_only",
			EvidenceKind:    "binary_capability",
			EvidenceLabel:   "No ML-KEM in Default Provider",
			Method:          "openssl list -kem-algorithms",
			Source:          osslPath,
			Confidence:      "high",
			Summary:         "Active OpenSSL default provider listed zero ML-KEM algorithms.",
			EvidenceDetail:  verOut,
			Limitations:     "Non-default providers or statically bundled services (Go/BoringSSL) may still negotiate ML-KEM.",
			AlgorithmsFound: []string{},
			Remediation:     "Upgrade OS to OpenSSL 3.5+ or front TLS with a Go 1.24+/1.27 terminator.",
		})
	}
}

func inspectOpenSSHCLI(rep *HostAuditReport) {
	sshPath, ok := findTrustedBinary("ssh", &rep.Warnings)
	if !ok {
		return
	}
	verOut, _ := runTrustedReadOnlyCmd(2*time.Second, sshPath, "-V")
	kexOut, kexErr := runTrustedReadOnlyCmd(2*time.Second, sshPath, "-Q", "kex")
	if kexErr != nil {
		rep.Findings = append(rep.Findings, AuditFinding{
			ID:              "openssh-client",
			Category:        "SSH",
			Name:            "OpenSSH Client Binary",
			Version:         verOut,
			EvidenceState:   "unknown",
			EvidenceKind:    "unknown",
			EvidenceLabel:   "Query Failed",
			Method:          "ssh -Q kex",
			Source:          sshPath,
			Confidence:      "low",
			Summary:         "Could not enumerate OpenSSH client KEX algorithms cleanly.",
			EvidenceDetail:  verOut,
			Limitations:     "ssh -Q returned non-zero status or timed out.",
			AlgorithmsFound: []string{},
			Remediation:     "Probe sshd live via `--target ssh://127.0.0.1:22` or inspect `sudo sshd -T | grep -i kexalgorithms`.",
		})
		return
	}

	var found []string
	hasMLKEM := false
	hasSNTRUP := false
	for _, line := range strings.Split(kexOut, "\n") {
		alg := strings.TrimSpace(line)
		switch alg {
		case "mlkem768x25519-sha256":
			hasMLKEM = true
			found = append(found, alg)
		case "sntrup761x25519-sha512@openssh.com", "sntrup761x25519-sha512":
			hasSNTRUP = true
			found = append(found, alg)
		}
	}

	switch {
	case hasMLKEM:
		rep.Findings = append(rep.Findings, AuditFinding{
			ID:              "openssh-client",
			Category:        "SSH",
			Name:            "OpenSSH Client Binary",
			Version:         verOut,
			EvidenceState:   "capable",
			EvidenceKind:    "binary_capability",
			EvidenceLabel:   "Client Capable (Probe sshd Live)",
			Method:          "ssh -Q kex",
			Source:          sshPath,
			Confidence:      "medium",
			Summary:         "Installed ssh client lists mlkem768x25519-sha256.",
			EvidenceDetail:  verOut,
			Limitations:     "ssh -Q inspects the client binary only, NOT sshd runtime configuration.",
			AlgorithmsFound: found,
			Remediation:     "Run `--target ssh://127.0.0.1:22` to inspect live sshd KEXINIT advertisement.",
		})
	case hasSNTRUP:
		rep.Findings = append(rep.Findings, AuditFinding{
			ID:              "openssh-client",
			Category:        "SSH",
			Name:            "OpenSSH Client Binary",
			Version:         verOut,
			EvidenceState:   "capable",
			EvidenceKind:    "binary_capability",
			EvidenceLabel:   "Client Interim PQC (sntrup761)",
			Method:          "ssh -Q kex",
			Source:          sshPath,
			Confidence:      "medium",
			Summary:         "Installed ssh client supports interim sntrup761x25519-sha512, not NIST ML-KEM-768.",
			EvidenceDetail:  verOut,
			Limitations:     "ssh -Q inspects client capabilities only, not sshd runtime config.",
			AlgorithmsFound: found,
			Remediation:     "Upgrade to OpenSSH 9.9+/10.x for mlkem768x25519-sha256 and probe sshd live via `--target ssh://127.0.0.1:22`.",
		})
	default:
		rep.Findings = append(rep.Findings, AuditFinding{
			ID:              "openssh-client",
			Category:        "SSH",
			Name:            "OpenSSH Client Binary",
			Version:         verOut,
			EvidenceState:   "classical_only",
			EvidenceKind:    "binary_capability",
			EvidenceLabel:   "Client Classical KEX Only",
			Method:          "ssh -Q kex",
			Source:          sshPath,
			Confidence:      "medium",
			Summary:         "Installed ssh client lists no hybrid post-quantum KEX algorithms.",
			EvidenceDetail:  verOut,
			Limitations:     "ssh -Q inspects client capabilities only.",
			AlgorithmsFound: []string{"curve25519-sha256"},
			Remediation:     "Plan upgrade to OpenSSH 10.x.",
		})
	}
}

func inspectStaticConfigs(rep *HostAuditReport, opts ProbeOptions, hostRootHandle *os.Root, hostRoot string) {
	// 1. Nginx static config via os.OpenRoot (strictly confined inside --host-root when mounted)
	nginxRoot := opts.NginxRoot
	nginxLogicalRoot := nginxRoot
	if nginxRoot == "" {
		if dir, ok := resolveConfinedHostDir(hostRootHandle, hostRoot, "/etc/nginx", &rep.Warnings); ok {
			nginxRoot = dir
			nginxLogicalRoot = "/etc/nginx"
		}
	}
	if nginxRoot != "" {
	if ngxRes, err := cfgparse.ParseNginxConfigWithLogical(nginxRoot, "nginx.conf", nginxLogicalRoot); err == nil && len(ngxRes.Directives) > 0 {
		for _, inc := range ngxRes.IncompleteIncludes {
			rep.Warnings = append(rep.Warnings, "nginx config: "+inc)
		}
		state := "configured"
		label := "Static Config Parsed"
		summary := fmt.Sprintf("Parsed %d TLS-relevant Nginx directives under %s.", len(ngxRes.Directives), ngxRes.RootDir)
		algs := []string{}
		if ngxRes.HasExplicitMLKEM && ngxRes.HasLegacyCurveLock {
			state = "configured"
			label = "Mixed Config — ML-KEM & Legacy Curve Pinning Coexist"
			summary = "Nginx config enables ML-KEM in at least one block, but another block pins a classical-only ssl_ecdh_curve/Groups directive (note: default_server SSL_CTX groups can also affect sibling vhosts on the same listener)."
			algs = append(algs, "X25519MLKEM768")
		} else if ngxRes.HasExplicitMLKEM {
			label = "Explicit ML-KEM Configured"
			summary = "Nginx static config explicitly includes an ML-KEM group."
			algs = append(algs, "X25519MLKEM768")
		} else if ngxRes.HasLegacyCurveLock {
			state = "classical_only"
			label = "Static Curve Pinning Detected"
			summary = "Nginx static config sets ssl_ecdh_curve or ssl_conf_command Groups without ML-KEM; this can override OpenSSL 3.5 defaults."
		} else if ngxRes.HasTLS13Missing && !ngxRes.HasTLS13 {
			state = "classical_only"
			label = "TLSv1.3 Missing in ssl_protocols"
			summary = "Nginx ssl_protocols does not include TLSv1.3 in inspected config blocks."
		}

		var details []string
		for _, d := range ngxRes.Directives {
			if d.Name == "ssl_protocols" || d.Name == "ssl_ecdh_curve" || d.Name == "ssl_conf_command" {
				details = append(details, fmt.Sprintf("%s:%d [%s] %s %s", filepath.Base(d.File), d.Line, d.Scope, d.Name, strings.Join(d.Args, " ")))
			}
		}
		if len(details) > 8 {
			details = details[:8]
		}
		rep.Findings = append(rep.Findings, AuditFinding{
			ID:              "config-nginx",
			Category:        "Static Config",
			Name:            "Nginx TLS Configuration",
			Version:         "nginx.conf",
			EvidenceState:   state,
			EvidenceKind:    "configured",
			EvidenceLabel:   label,
			Method:          "os.OpenRoot bounded Nginx tokenizer",
			Source:          filepath.Join(ngxRes.RootDir, ngxRes.EntryFile),
			Confidence:      "medium",
			Summary:         summary,
			EvidenceDetail:  strings.Join(details, " ; "),
			Limitations:     "On-disk config may differ from loaded worker state, and out-of-root includes are skipped. Confirm with live --target handshake.",
			AlgorithmsFound: algs,
			Remediation:     "Remove legacy ssl_ecdh_curve locks (or list X25519MLKEM768 first on OpenSSL 3.5+), run `nginx -t`, reload, and verify via --target.",
		})
	}
	}

	// 2. OpenSSH sshd_config via os.OpenRoot (first-match-wins + +/-/^ preservation + /usr/etc/ssh usr-merge fallback)
	sshRoot := opts.SSHRoot
	sshLogicalRoot := sshRoot
	sshAdminDropIn := ""
	sshLogicalAdmin := ""
	if sshRoot == "" {
		if etcSSH, ok := resolveConfinedHostDir(hostRootHandle, hostRoot, "/etc/ssh", &rep.Warnings); ok {
			if _, fErr := os.Stat(filepath.Join(etcSSH, "sshd_config")); fErr == nil {
				sshRoot = etcSSH
				sshLogicalRoot = "/etc/ssh"
			}
		}
		if sshRoot == "" {
			if usrSSH, ok := resolveConfinedHostDir(hostRootHandle, hostRoot, "/usr/etc/ssh", &rep.Warnings); ok {
				if _, fErr := os.Stat(filepath.Join(usrSSH, "sshd_config")); fErr == nil {
					sshRoot = usrSSH
					sshLogicalRoot = "/usr/etc/ssh"
					if dropIn, dOK := resolveConfinedHostDir(hostRootHandle, hostRoot, "/etc/ssh/sshd_config.d", &rep.Warnings); dOK {
						sshAdminDropIn = dropIn
						sshLogicalAdmin = "/etc/ssh/sshd_config.d"
					}
				}
			}
		}
	}
	if sshRoot != "" {
	if sshRes, err := cfgparse.ParseSSHDConfigWithLogical(sshRoot, "sshd_config", sshAdminDropIn, sshLogicalRoot, sshLogicalAdmin); err == nil && (sshRes.EffectiveKex != nil || len(sshRes.IncompleteIncludes) > 0) {
		for _, inc := range sshRes.IncompleteIncludes {
			rep.Warnings = append(rep.Warnings, "sshd_config: "+inc)
		}
		if sshRes.EffectiveKex != nil {
			ek := sshRes.EffectiveKex
			state := "configured"
			label := "KexAlgorithms Configured"
			algs := []string{}
			summary := fmt.Sprintf("First-match global KexAlgorithms found at %s:%d.", filepath.Base(ek.File), ek.Line)
			if ek.Modifier != "" {
				state = "unknown"
				label = fmt.Sprintf("Relative Modifier (%s) — Effective List Depends on sshd Defaults", ek.Modifier)
				summary = fmt.Sprintf("KexAlgorithms uses relative modifier %q (%s); effective list depends on installed sshd defaults.", ek.Modifier, ek.RawValue)
			} else if strings.Contains(ek.RawValue, "mlkem768x25519-sha256") {
				label = "Explicit ML-KEM KexAlgorithms"
				algs = append(algs, "mlkem768x25519-sha256")
			} else if strings.Contains(ek.RawValue, "sntrup761x25519-sha512") {
				label = "Interim sntrup761 KexAlgorithms"
				algs = append(algs, "sntrup761x25519-sha512")
			} else {
				state = "classical_only"
				label = "Static Classical KexAlgorithms Override"
			}
			rep.Findings = append(rep.Findings, AuditFinding{
				ID:              "config-sshd",
				Category:        "Static Config",
				Name:            "OpenSSH Server Config (sshd_config)",
				Version:         "sshd_config",
				EvidenceState:   state,
				EvidenceKind:    "configured",
				EvidenceLabel:   label,
				Method:          "os.OpenRoot OpenSSH first-match parser",
				Source:          fmt.Sprintf("%s:%d", ek.File, ek.Line),
				Confidence:      "medium",
				Summary:         summary,
				EvidenceDetail:  fmt.Sprintf("KexAlgorithms=%s (matchBlocks=%t)", ek.RawValue, sshRes.HasMatchBlocks),
				Limitations:     "Static config cannot resolve relative +/-/^ defaults or running sshd state; verify live via `--target ssh://127.0.0.1:22`.",
				AlgorithmsFound: algs,
				Remediation:     "Ensure KexAlgorithms does not strip mlkem768x25519-sha256 on OpenSSH 9.9+/10.x; test with `sshd -t` before reloading.",
			})
		}
	}
	}

	// 3. PostgreSQL static config (explicit dir or multi-distro auto-discovery confined inside --host-root)
	pgDir := opts.PostgresDir
	pgLogicalDir := pgDir
	if pgDir == "" {
		pgDir = discoverPostgresDirAt(hostRootHandle, hostRoot, &rep.Warnings)
		if pgDir != "" && hostRoot != "" {
			if rel, rErr := filepath.Rel(filepath.Clean(hostRoot), filepath.Clean(pgDir)); rErr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				pgLogicalDir = "/" + filepath.ToSlash(rel)
			}
		} else {
			pgLogicalDir = pgDir
		}
	}
	if pgDir != "" {
		if pgRes, err := cfgparse.ParsePostgresConfigInHostRoot(pgDir, "postgresql.conf", hostRootHandle, pgLogicalDir); err == nil && len(pgRes.Effective) > 0 {
			for _, inc := range pgRes.IncompleteIncludes {
				rep.Warnings = append(rep.Warnings, "postgresql.conf: "+inc)
			}
			var parts []string
			for _, k := range []string{"ssl", "ssl_min_protocol_version", "ssl_groups", "ssl_ecdh_curve"} {
				if d, ok := pgRes.Effective[k]; ok {
					parts = append(parts, fmt.Sprintf("%s=%s (%s:%d)", k, d.Value, filepath.Base(d.File), d.Line))
				}
			}
			state := "configured"
			label := "PostgreSQL TLS Config Parsed"
			algs := []string{}
			if sslDir, ok := pgRes.Effective["ssl"]; ok && strings.EqualFold(sslDir.Value, "off") {
				state = "classical_only"
				label = "PostgreSQL SSL Off in Config"
			} else if grp, ok := pgRes.Effective["ssl_groups"]; ok && strings.Contains(strings.ToUpper(grp.Value), "MLKEM") {
				label = "PostgreSQL 18+ ssl_groups ML-KEM Configured"
				algs = append(algs, "X25519MLKEM768")
			}
			rep.Findings = append(rep.Findings, AuditFinding{
				ID:              "config-postgres",
				Category:        "Static Config",
				Name:            "PostgreSQL TLS Configuration",
				Version:         filepath.Base(pgDir),
				EvidenceState:   state,
				EvidenceKind:    "configured",
				EvidenceLabel:   label,
				Method:          "os.OpenRoot PostgreSQL last-wins + auto.conf parser",
				Source:          filepath.Join(pgRes.RootDir, pgRes.EntryFile),
				Confidence:      "medium",
				Summary:         fmt.Sprintf("Parsed effective PostgreSQL TLS directives (auto.conf loaded=%t).", pgRes.AutoConfLoaded),
				EvidenceDetail:  strings.Join(parts, " ; "),
				Limitations:     "Command-line flags or pending reloads may differ from on-disk config. Verify live via `--target postgres://127.0.0.1:5432?mode=auto`.",
				AlgorithmsFound: algs,
				Remediation:     "On PostgreSQL 18+ with OpenSSL 3.5+, set ssl_groups = 'X25519MLKEM768:X25519'; PostgreSQL 17 and earlier pin ssl_ecdh_curve via OBJ_sn2nid (classical P-256) and require upgrading to PG 18+ or terminating TLS in front of PG.",
			})
		}
	}
	// 4. Caddy static config (Caddyfile via os.OpenRoot, confined inside --host-root)
	caddyRoot := opts.CaddyRoot
	if caddyRoot == "" {
		if dir, ok := resolveConfinedHostDir(hostRootHandle, hostRoot, "/etc/caddy", &rep.Warnings); ok {
			caddyRoot = dir
		}
	}
	if caddyRoot != "" {
		if cRes, err := cfgparse.ParseCaddyConfig(caddyRoot, "Caddyfile"); err == nil {
			appendDaemonConfigFinding(rep, cRes,
				"config-caddy", "Caddy TLS Configuration", "Caddyfile",
				"Remove explicit classical-only `curves` blocks in Caddyfile so Go 1.24+ stdlib prefers X25519MLKEM768 automatically, then verify live via --target.")
		}
	}

	// 5. Apache HTTPD static SSL config (/etc/apache2 or /etc/httpd via os.OpenRoot, confined inside --host-root)
	apacheRoot := opts.ApacheRoot
	if apacheRoot == "" {
		if dir, ok := resolveConfinedHostDir(hostRootHandle, hostRoot, "/etc/apache2", &rep.Warnings); ok {
			apacheRoot = dir
		} else if dir, ok := resolveConfinedHostDir(hostRootHandle, hostRoot, "/etc/httpd", &rep.Warnings); ok {
			apacheRoot = dir
		}
	}
	if apacheRoot != "" {
		if aRes, err := cfgparse.ParseApacheConfig(apacheRoot); err == nil && (len(aRes.Directives) > 0 || len(aRes.IncompleteIncludes) > 0) {
			appendDaemonConfigFinding(rep, aRes,
				"config-apache", "Apache HTTPD SSL Configuration", "mod_ssl",
				"Ensure SSLProtocol includes TLSv1.3 and SSLOpenSSLConfCmd Groups does not strip X25519MLKEM768 on OpenSSL 3.5+ hosts.")
		}
	}

	// 6. HAProxy static config (/etc/haproxy/haproxy.cfg via os.OpenRoot, confined inside --host-root)
	haproxyRoot := opts.HAProxyRoot
	if haproxyRoot == "" {
		if dir, ok := resolveConfinedHostDir(hostRootHandle, hostRoot, "/etc/haproxy", &rep.Warnings); ok {
			haproxyRoot = dir
		}
	}
	if haproxyRoot != "" {
		if hRes, err := cfgparse.ParseHAProxyConfig(haproxyRoot, "haproxy.cfg"); err == nil && len(hRes.Directives) > 0 {
			appendDaemonConfigFinding(rep, hRes,
				"config-haproxy", "HAProxy TLS Configuration", "haproxy.cfg",
				"Ensure ssl-default-bind-curves lists X25519MLKEM768 first (or stays unset on OpenSSL 3.5+) and TLS 1.3 is not disabled.")
		}
	}
}

func appendDaemonConfigFinding(rep *HostAuditReport, res *cfgparse.DaemonTLSConfigResult, id, name, ver, remediation string) {
	for _, inc := range res.IncompleteIncludes {
		rep.Warnings = append(rep.Warnings, res.Daemon+" config: "+inc)
	}
	state := "configured"
	label := fmt.Sprintf("%s Static Config Parsed", strings.ToUpper(res.Daemon[:1])+res.Daemon[1:])
	summary := fmt.Sprintf("Inspected %d %s config file(s) under %s.", len(res.FilesInspected), res.Daemon, res.RootDir)
	algs := []string{}
	// Never let HasExplicitMLKEM in one block suppress classical pinning in another vhost/bind (Codex P2-6).
	if res.HasTLS13Disabled {
		state = "classical_only"
		label = "TLS 1.3 Disabled in Static Config"
		summary = fmt.Sprintf("%s static config explicitly disables TLS 1.3 in at least one block, preventing hybrid ML-KEM key exchange.", res.Daemon)
	} else if res.HasExplicitMLKEM && res.HasLegacyCurveLock {
		state = "classical_only"
		label = "Mixed Config — ML-KEM & Classical Curve Pinning Coexist"
		summary = fmt.Sprintf("%s static config contains BOTH ML-KEM and classical-only curve pins across inspected blocks/files; classical pinning may restrict affected listeners.", res.Daemon)
		algs = append(algs, "X25519MLKEM768")
	} else if res.HasLegacyCurveLock {
		state = "classical_only"
		label = "Legacy Classical Curve Pinning Detected"
		summary = fmt.Sprintf("%s static config pins classical curves without ML-KEM, which can override TLS library PQC defaults.", res.Daemon)
	} else if res.HasExplicitMLKEM {
		label = "Explicit ML-KEM Configured"
		summary = fmt.Sprintf("%s static config explicitly configures ML-KEM hybrid groups.", res.Daemon)
		algs = append(algs, "X25519MLKEM768")
	} else if len(res.IncompleteIncludes) > 0 {
		state = "unknown"
		label = "Incomplete Static Config (Unexpanded Includes)"
		summary = fmt.Sprintf("%s static config contains unexpanded include/import directives; effective TLS config could not be fully determined.", res.Daemon)
	}
	detail := strings.Join(res.Directives, " ; ")
	if detail == "" {
		detail = fmt.Sprintf("files=%s (no custom TLS curve/protocol override found)", strings.Join(res.FilesInspected, ","))
	}
	if len(res.IncompleteIncludes) > 0 {
		detail += " ; incomplete=" + strings.Join(res.IncompleteIncludes, ", ")
	}
	rep.Findings = append(rep.Findings, AuditFinding{
		ID:              id,
		Category:        "Static Config",
		Name:            name,
		Version:         ver,
		EvidenceState:   state,
		EvidenceKind:    "configured",
		EvidenceLabel:   label,
		Method:          "os.OpenRoot bounded daemon config parser",
		Source:          res.RootDir,
		Confidence:      "medium",
		Summary:         summary,
		EvidenceDetail:  detail,
		Limitations:     "Static config files may differ from loaded worker state and unexpanded includes are not evaluated; verify live negotiation via --target.",
		AlgorithmsFound: algs,
		Remediation:     remediation,
	})
}

func discoverPostgresDirAt(hostRootHandle *os.Root, hostRoot string, warnings *[]string) string {
	globs := []string{
		"etc/postgresql/*/main/postgresql.conf",
		"etc/postgresql/*/*/postgresql.conf",
		"var/lib/pgsql/*/data/postgresql.conf",
		"var/lib/pgsql/data/postgresql.conf",
		"var/lib/postgres/data/postgresql.conf",
	}
	if hostRootHandle != nil {
		for _, pattern := range globs {
			if matches, err := fs.Glob(hostRootHandle.FS(), pattern); err == nil && len(matches) > 0 {
				sort.Strings(matches)
				dirRel := "/" + filepath.ToSlash(filepath.Dir(matches[len(matches)-1]))
				if dir, ok := resolveConfinedHostDir(hostRootHandle, hostRoot, dirRel, warnings); ok {
					return dir
				}
			}
		}
		return ""
	}
	for _, pattern := range globs {
		if matches, err := filepath.Glob("/" + pattern); err == nil && len(matches) > 0 {
			sort.Strings(matches)
			return filepath.Dir(matches[len(matches)-1])
		}
	}
	return ""
}

func runBoundedTargetProbes(ctx context.Context, specs []wire.TargetSpec, gmCAPEM []byte) ([]AuditFinding, []string) {
	results := make([]AuditFinding, len(specs))
	certTermsByIdx := make([][]string, len(specs))
	sem := make(chan struct{}, probeConcurrencyLimit)
	var wg sync.WaitGroup

	for i, spec := range specs {
		wg.Add(1)
		go func(idx int, sp wire.TargetSpec) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[idx] = buildBudgetSkippedFinding(idx, sp)
				return
			}
			if ctx.Err() != nil {
				results[idx] = buildBudgetSkippedFinding(idx, sp)
				return
			}

			tCtx, cancel := context.WithTimeout(ctx, probePerTargetTimeout)
			defer cancel()

			switch sp.Scheme {
			case "ssh":
				results[idx] = executeSSHTarget(tCtx, idx, sp)
			case "postgres":
				results[idx] = executePostgresTarget(tCtx, idx, sp)
			case "mysql":
				results[idx] = executeMySQLTarget(tCtx, idx, sp)
			case "smtp":
				results[idx] = executeStartTLSTarget(tCtx, idx, sp, "smtp")
			case "imap":
				results[idx] = executeStartTLSTarget(tCtx, idx, sp, "imap")
			case "tlcp", "gm-tls13":
				f, ct := executeGMTarget(tCtx, idx, sp, gmCAPEM)
				results[idx] = f
				certTermsByIdx[idx] = ct
			default:
				results[idx] = executeTLSTarget(tCtx, idx, sp)
			}
		}(i, spec)
	}
	wg.Wait()
	var allCertTerms []string
	for _, list := range certTermsByIdx {
		allCertTerms = append(allCertTerms, list...)
	}
	return results, allCertTerms
}

func buildBudgetSkippedFinding(idx int, sp wire.TargetSpec) AuditFinding {
	prefix := "live-tls"
	cat := "Live Endpoint (TLS)"
	switch sp.Scheme {
	case "ssh":
		prefix = "live-ssh"
		cat = "Live Endpoint (SSH)"
	case "postgres":
		prefix = "live-pg"
		cat = "Live Endpoint (PostgreSQL)"
	case "mysql":
		prefix = "live-mysql"
		cat = "Live Endpoint (MySQL)"
	case "smtp":
		prefix = "live-smtp"
		cat = "Live Endpoint (SMTP STARTTLS)"
	case "imap":
		prefix = "live-imap"
		cat = "Live Endpoint (IMAP STARTTLS)"
	case "rediss":
		prefix = "live-redis"
		cat = "Live Endpoint (Redis TLS)"
	case "tlcp":
		prefix = "live-tlcp"
		cat = "Live Endpoint (GM/T TLCP)"
	case "gm-tls13":
		prefix = "live-gm-tls13-" + sp.GMMode
		cat = "Live Endpoint (GM/T TLS 1.3)"
	}
	return AuditFinding{
		ID:               sanitizeID(fmt.Sprintf("%s-%d-%s", prefix, idx+1, sp.Addr)),
		Category:         cat,
		Name:             fmt.Sprintf("Endpoint %s", sp.Addr),
		Version:          "skipped",
		EvidenceState:    "unknown",
		EvidenceKind:     "unknown",
		EvidenceLabel:    "Skipped (Probe Budget Exhausted)",
		Method:           "Skipped before dial (global deadline reached)",
		Source:           sp.Addr,
		Endpoint:         sp.Raw,
		CertVerifyStatus: "not_attempted",
		Confidence:       "low",
		Summary:          fmt.Sprintf("Target %s was not dialed because the global probe timeout expired while queued.", sp.Addr),
		EvidenceDetail:   "budget_exhausted_before_dial",
		Limitations:      "Endpoint was never contacted; re-run with fewer targets or a larger --timeout.",
		AlgorithmsFound:  []string{},
		Remediation:      "Increase --timeout or split targets into smaller batches.",
	}
}

func executeTLSTarget(ctx context.Context, idx int, sp wire.TargetSpec) AuditFinding {
	id := sanitizeID(fmt.Sprintf("live-tls-%d-%s", idx+1, sp.Addr))
	obs, err := wire.ProbeLocalTLS(ctx, sp)
	if err != nil {
		return AuditFinding{
			ID:               id,
			Category:         "Live Endpoint (TLS)",
			Name:             fmt.Sprintf("TLS Endpoint %s", sp.Addr),
			Version:          "unreachable",
			EvidenceState:    "unknown",
			EvidenceKind:     "unknown",
			EvidenceLabel:    "Handshake Failed / Unknown",
			Method:           "Go 1.27 TLS 1.3 Hybrid ML-KEM Client",
			Source:           sp.Addr,
			Endpoint:         sp.Raw,
			CertVerifyStatus: "not_attempted",
			Confidence:       "low",
			Summary:          fmt.Sprintf("Could not complete TLS handshake against %s (timeout, refusal, mTLS client-cert requirement, or unsupported profile).", sp.Addr),
			EvidenceDetail:   err.Error(),
			Limitations:      "A failed handshake does not prove absence of PQC support; check reachability, SNI, ALPN, or mTLS policy.",
			AlgorithmsFound:  []string{},
			Remediation:      "Verify listener address, SNI (?sni=...), and firewall/mTLS settings before re-probing.",
		}
	}

	chromeStatus := "unknown"
	if len(obs.PeerCertDERs) > 0 {
		parsedCerts := make([]*x509.Certificate, 0, len(obs.PeerCertDERs))
		for _, der := range obs.PeerCertDERs {
			if c, cErr := x509.ParseCertificate(der); cErr == nil && c != nil {
				parsedCerts = append(parsedCerts, c)
			}
		}
		if len(parsedCerts) > 0 {
			verifyName := sp.SNI
			if verifyName == "" {
				verifyName = sp.Host
			}
			if verifyName != "" {
				if c27 := AnalyzeChrome2027WithSCTs(verifyName, parsedCerts, obs.TLSSCTs, time.Now()); c27.Status != "" {
					chromeStatus = c27.Status
				}
			}
		}
	}

	if obs.IsHybridMLKEM {
		return AuditFinding{
			ID:               id,
			Category:         "Live Endpoint (TLS)",
			Name:             fmt.Sprintf("TLS Endpoint %s", sp.Addr),
			Version:          obs.Version,
			EvidenceState:    "observed_live",
			EvidenceKind:     "negotiated",
			EvidenceLabel:    fmt.Sprintf("Observed Live (%s)", obs.NegotiatedGroup),
			Method:           "Go 1.27 TLS 1.3 Hybrid ML-KEM Handshake",
			Source:           sp.Addr,
			Endpoint:         sp.Raw,
			CertVerifyStatus: obs.CertVerifyStatus,
			Chrome2027Status: chromeStatus,
			Confidence:       "high",
			Summary:          fmt.Sprintf("Negotiated %s with %s in %dms (certVerify=%s, chrome2027=%s).", obs.Version, obs.NegotiatedGroup, obs.HandshakeMs, obs.CertVerifyStatus, chromeStatus),
			EvidenceDetail:   fmt.Sprintf("cipher=%s group=%s alpn=%s certVerify=%s chrome2027=%s subject=%s", obs.CipherSuite, obs.NegotiatedGroup, obs.ALPN, obs.CertVerifyStatus, chromeStatus, obs.LeafSubject),
			Limitations:      "Reflects one client profile, SNI, and connection instant; if certVerify!=verified, server identity was not authenticated against system trust roots.",
			AlgorithmsFound:  []string{obs.NegotiatedGroup},
			Remediation:      "Hybrid ML-KEM negotiation confirmed for this endpoint and client profile.",
		}
	}

	return AuditFinding{
		ID:               id,
		Category:         "Live Endpoint (TLS)",
		Name:             fmt.Sprintf("TLS Endpoint %s", sp.Addr),
		Version:          obs.Version,
		EvidenceState:    "classical_only", // v1 compatibility enum
		EvidenceKind:     "negotiated",
		EvidenceLabel:    fmt.Sprintf("Classical Negotiated (This Attempt: %s)", obs.NegotiatedGroup),
		Method:           "Go 1.27 TLS 1.3 Hybrid ML-KEM Handshake",
		Source:           sp.Addr,
		Endpoint:         sp.Raw,
		CertVerifyStatus: obs.CertVerifyStatus,
		Chrome2027Status: chromeStatus,
		Confidence:       "high",
		Summary:          fmt.Sprintf("Negotiated classical %s (%s) in this attempt despite offering X25519MLKEM768/SecP256r1MLKEM768/SecP384r1MLKEM1024.", obs.NegotiatedGroup, obs.Version),
		EvidenceDetail:   fmt.Sprintf("cipher=%s group=%s alpn=%s certVerify=%s subject=%s", obs.CipherSuite, obs.NegotiatedGroup, obs.ALPN, obs.CertVerifyStatus, obs.LeafSubject),
		Limitations:      "Single-attempt negotiation does not rule out PQC support under a different SNI, ALPN, virtual host, or server preference order.",
		AlgorithmsFound:  []string{obs.NegotiatedGroup},
		Remediation:      "Check whether this listener links OpenSSL < 3.5 or pins legacy ssl_ecdh_curve / TLS 1.2.",
	}
}

func executeSSHTarget(ctx context.Context, idx int, sp wire.TargetSpec) AuditFinding {
	id := sanitizeID(fmt.Sprintf("live-ssh-%d-%s", idx+1, sp.Addr))
	obs, err := wire.ProbeSSHKexInitSpec(ctx, sp)
	if err != nil {
		return AuditFinding{
			ID:              id,
			Category:        "Live Endpoint (SSH)",
			Name:            fmt.Sprintf("SSH Server %s", sp.Addr),
			Version:         "unreachable",
			EvidenceState:   "unknown",
			EvidenceKind:    "unknown",
			EvidenceLabel:   "SSH KEXINIT Failed / Unknown",
			Method:          "RFC 4253 SSH_MSG_KEXINIT wire probe",
			Source:          sp.Addr,
			Endpoint:        sp.Raw,
			Confidence:      "low",
			Summary:         fmt.Sprintf("Could not read SSH_MSG_KEXINIT from %s.", sp.Addr),
			EvidenceDetail:  err.Error(),
			Limitations:     "Connection failure, banner timeout, or rate-limit/MaxStartups disconnect does not prove lack of SSH PQC support.",
			AlgorithmsFound: []string{},
			Remediation:     "Confirm sshd is listening on this address and check `sudo sshd -T | grep -i kexalgorithms`.",
		}
	}

	topKex := obs.KexAlgorithms
	if len(topKex) > 5 {
		topKex = topKex[:5]
	}
	detail := fmt.Sprintf("banner=%s topKex=%s pseudo=%s (%dms)",
		obs.ServerBanner, strings.Join(topKex, ","), strings.Join(obs.PseudoAlgorithms, ","), obs.DurationMs)

	switch {
	case obs.HasMLKEM768:
		prefNote := "advertised (not first)"
		if obs.MLKEMPreferred {
			prefNote = "listed first"
		}
		return AuditFinding{
			ID:              id,
			Category:        "Live Endpoint (SSH)",
			Name:            fmt.Sprintf("SSH Server %s", sp.Addr),
			Version:         obs.ServerBanner,
			EvidenceState:   "observed_live",
			EvidenceKind:    "advertised",
			EvidenceLabel:   "Advertised ML-KEM (Unauthenticated)",
			Method:          "RFC 4253 SSH_MSG_KEXINIT wire probe",
			Source:          sp.Addr,
			Endpoint:        sp.Raw,
			Confidence:      "high",
			Summary:         fmt.Sprintf("Server advertised mlkem768x25519-sha256 in SSH_MSG_KEXINIT (%s; zero auth attempted).", prefNote),
			EvidenceDetail:  detail,
			Limitations:     "SSH_MSG_KEXINIT is an unauthenticated cleartext advertisement; actual negotiated KEX also depends on each SSH client's preference order.",
			AlgorithmsFound: []string{"mlkem768x25519-sha256"},
			Remediation:     "Verify client fleets also run OpenSSH 9.9+/10.x to negotiate mlkem768x25519-sha256.",
		}
	case obs.HasSNTRUP761:
		return AuditFinding{
			ID:              id,
			Category:        "Live Endpoint (SSH)",
			Name:            fmt.Sprintf("SSH Server %s", sp.Addr),
			Version:         obs.ServerBanner,
			EvidenceState:   "capable",
			EvidenceKind:    "advertised",
			EvidenceLabel:   "Advertised Interim sntrup761 (Unauthenticated)",
			Method:          "RFC 4253 SSH_MSG_KEXINIT wire probe",
			Source:          sp.Addr,
			Endpoint:        sp.Raw,
			Confidence:      "high",
			Summary:         "Server advertised interim sntrup761x25519-sha512 (non-NIST) without mlkem768x25519-sha256.",
			EvidenceDetail:  detail,
			Limitations:     "Unauthenticated KEXINIT advertisement; client preference determines negotiated algorithm.",
			AlgorithmsFound: []string{"sntrup761x25519-sha512"},
			Remediation:     "Upgrade sshd to OpenSSH 9.9+/10.x and remove legacy KexAlgorithms locks to add mlkem768x25519-sha256.",
		}
	default:
		algs := []string{}
		if len(obs.KexAlgorithms) > 0 {
			algs = append(algs, obs.KexAlgorithms[0])
		}
		return AuditFinding{
			ID:              id,
			Category:        "Live Endpoint (SSH)",
			Name:            fmt.Sprintf("SSH Server %s", sp.Addr),
			Version:         obs.ServerBanner,
			EvidenceState:   "classical_only",
			EvidenceKind:    "advertised",
			EvidenceLabel:   "Advertised Classical KEX (Unauthenticated)",
			Method:          "RFC 4253 SSH_MSG_KEXINIT wire probe",
			Source:          sp.Addr,
			Endpoint:        sp.Raw,
			Confidence:      "high",
			Summary:         "Server SSH_MSG_KEXINIT advertised zero hybrid post-quantum KEX algorithms in this connection.",
			EvidenceDetail:  detail,
			Limitations:     "Unauthenticated KEXINIT advertisement on this address/Match context; conditional Match blocks may advertise different KEX.",
			AlgorithmsFound: algs,
			Remediation:     "Upgrade to OpenSSH 9.9+/10.x or remove classical KexAlgorithms pinning in sshd_config.",
		}
	}
}

func executePostgresTarget(ctx context.Context, idx int, sp wire.TargetSpec) AuditFinding {
	id := sanitizeID(fmt.Sprintf("live-pg-%d-%s", idx+1, sp.Addr))
	obs, err := wire.ProbePostgresTLS(ctx, sp)
	if err != nil {
		return AuditFinding{
			ID:               id,
			Category:         "Live Endpoint (PostgreSQL)",
			Name:             fmt.Sprintf("PostgreSQL %s", sp.Addr),
			Version:          "unreachable",
			EvidenceState:    "unknown",
			EvidenceKind:     "unknown",
			EvidenceLabel:    "PostgreSQL TLS Probe Failed / Unknown",
			Method:           fmt.Sprintf("PostgreSQL TLS probe (mode=%s)", sp.PGMode),
			Source:           sp.Addr,
			Endpoint:         sp.Raw,
			CertVerifyStatus: "not_attempted",
			Confidence:       "low",
			Summary:          fmt.Sprintf("Could not complete PostgreSQL TLS probe against %s.", sp.Addr),
			EvidenceDetail:   err.Error(),
			Limitations:      "Connection error, EOF, or proxy policy does not prove PostgreSQL TLS capability.",
			AlgorithmsFound:  []string{},
			Remediation:      "Check listener port, pg_hba.conf, and try `?mode=direct` (PG 17+) or `?mode=sslrequest`.",
		}
	}

	if obs.ModeObserved == "declined" {
		return AuditFinding{
			ID:               id,
			Category:         "Live Endpoint (PostgreSQL)",
			Name:             fmt.Sprintf("PostgreSQL %s", sp.Addr),
			Version:          "SSLRequest declined ('N')",
			EvidenceState:    "classical_only", // v1 compatibility bucket; EvidenceKind="refused_tls" distinguishes plaintext from classical TLS
			EvidenceKind:     "refused_tls",
			EvidenceLabel:    "Plaintext Only — SSLRequest Declined ('N')",
			Method:           fmt.Sprintf("PostgreSQL SSLRequest (mode=%s)", obs.ModeRequested),
			Source:           sp.Addr,
			Endpoint:         sp.Raw,
			CertVerifyStatus: "not_attempted",
			Confidence:       "high",
			Summary:          "Endpoint responded 'N' to PostgreSQL SSLRequest (TLS refused / plaintext only; no credentials sent).",
			EvidenceDetail:   fmt.Sprintf("modeRequested=%s response=N (%dms)", obs.ModeRequested, obs.DurationMs),
			Limitations:      "'N' indicates this endpoint declined SSLRequest (no TLS negotiated); a separate listener or PG 17+ Direct ALPN proxy might still support TLS.",
			AlgorithmsFound:  []string{},
			Remediation:      "Enable `ssl = on` and `ssl_min_protocol_version = 'TLSv1.3'` in postgresql.conf.",
		}
	}

	if obs.IsHybridMLKEM {
		return AuditFinding{
			ID:               id,
			Category:         "Live Endpoint (PostgreSQL)",
			Name:             fmt.Sprintf("PostgreSQL %s", sp.Addr),
			Version:          obs.TLSVersion,
			EvidenceState:    "observed_live",
			EvidenceKind:     "negotiated",
			EvidenceLabel:    fmt.Sprintf("Observed Live (%s via %s)", obs.NegotiatedGroup, obs.ModeObserved),
			Method:           fmt.Sprintf("PostgreSQL %s + Go 1.27 TLS 1.3", obs.ModeObserved),
			Source:           sp.Addr,
			Endpoint:         sp.Raw,
			CertVerifyStatus: obs.CertVerifyStatus,
			Confidence:       "high",
			Summary:          fmt.Sprintf("PostgreSQL negotiated %s with %s via %s (certVerify=%s).", obs.TLSVersion, obs.NegotiatedGroup, obs.ModeObserved, obs.CertVerifyStatus),
			EvidenceDetail:   fmt.Sprintf("mode=%s cipher=%s group=%s alpn=%s certVerify=%s subject=%s", obs.ModeObserved, obs.CipherSuite, obs.NegotiatedGroup, obs.ALPN, obs.CertVerifyStatus, obs.LeafSubject),
			Limitations:      "Single-attempt observation without client authentication; verify application DB drivers (libpq/pgx) also support ML-KEM.",
			AlgorithmsFound:  []string{obs.NegotiatedGroup},
			Remediation:      "Hybrid ML-KEM confirmed on this PostgreSQL endpoint.",
		}
	}

	return AuditFinding{
		ID:               id,
		Category:         "Live Endpoint (PostgreSQL)",
		Name:             fmt.Sprintf("PostgreSQL %s", sp.Addr),
		Version:          obs.TLSVersion,
		EvidenceState:    "classical_only",
		EvidenceKind:     "negotiated",
		EvidenceLabel:    fmt.Sprintf("Classical Negotiated (This Attempt: %s)", obs.NegotiatedGroup),
		Method:           fmt.Sprintf("PostgreSQL %s + Go 1.27 TLS 1.3", obs.ModeObserved),
		Source:           sp.Addr,
		Endpoint:         sp.Raw,
		CertVerifyStatus: obs.CertVerifyStatus,
		Confidence:       "high",
		Summary:          fmt.Sprintf("PostgreSQL negotiated classical %s (%s via %s) in this attempt.", obs.NegotiatedGroup, obs.TLSVersion, obs.ModeObserved),
		EvidenceDetail:   fmt.Sprintf("mode=%s cipher=%s group=%s alpn=%s certVerify=%s subject=%s", obs.ModeObserved, obs.CipherSuite, obs.NegotiatedGroup, obs.ALPN, obs.CertVerifyStatus, obs.LeafSubject),
		Limitations:      "Reflects one client attempt; confirm linked OpenSSL version and ssl_groups (PG 18+) / default groups (PG 17).",
		AlgorithmsFound:  []string{obs.NegotiatedGroup},
		Remediation:      "Upgrade host OpenSSL to 3.5+ (and configure ssl_groups on PostgreSQL 18+) or front with a PQC TLS proxy.",
	}
}

func evalChrome2027FromDERs(sp wire.TargetSpec, ders [][]byte, tlsSCTs [][]byte) string {
	// Always pass the effective verification identity (explicit SNI or target host) so x509.Verify
	// never skips hostname/IP-SAN matching (Codex P1-3).
	verifyName := sp.SNI
	if verifyName == "" {
		verifyName = sp.Host
	}
	if verifyName == "" || len(ders) == 0 {
		return "unknown"
	}
	parsed := make([]*x509.Certificate, 0, len(ders))
	for _, der := range ders {
		if c, err := x509.ParseCertificate(der); err == nil && c != nil {
			parsed = append(parsed, c)
		}
	}
	if len(parsed) == 0 {
		return "unknown"
	}
	if c27 := AnalyzeChrome2027WithSCTs(verifyName, parsed, tlsSCTs, time.Now()); c27.Status != "" {
		return c27.Status
	}
	return "unknown"
}

func executeMySQLTarget(ctx context.Context, idx int, sp wire.TargetSpec) AuditFinding {
	id := sanitizeID(fmt.Sprintf("live-mysql-%d-%s", idx+1, sp.Addr))
	obs, err := wire.ProbeMySQLTLS(ctx, sp)
	if err != nil {
		ver := "unreachable"
		mode := "error"
		if obs != nil {
			if obs.ServerVersion != "" {
				ver = obs.ServerVersion
			}
			mode = obs.ModeObserved
		}
		return AuditFinding{
			ID:               id,
			Category:         "Live Endpoint (MySQL)",
			Name:             fmt.Sprintf("MySQL/MariaDB %s", sp.Addr),
			Version:          ver,
			EvidenceState:    "unknown",
			EvidenceKind:     "unknown",
			EvidenceLabel:    fmt.Sprintf("MySQL TLS Probe Failed (%s)", mode),
			Method:           "MySQL Handshake v10 + SSLRequest (Zero Credentials)",
			Source:           sp.Addr,
			Endpoint:         sp.Raw,
			CertVerifyStatus: "not_attempted",
			Confidence:       "low",
			Summary:          fmt.Sprintf("Could not complete MySQL/MariaDB TLS probe against %s (%s).", sp.Addr, mode),
			EvidenceDetail:   err.Error(),
			Limitations:      "Zero credentials sent; server access ACLs (e.g. host not allowed) or non-v10 protocols prevent TLS upgrade observation.",
			AlgorithmsFound:  []string{},
			Remediation:      "Confirm MySQL/MariaDB listener allows TLS connections from this host and retry --target.",
		}
	}

	if obs.ModeObserved == "declined" {
		return AuditFinding{
			ID:               id,
			Category:         "Live Endpoint (MySQL)",
			Name:             fmt.Sprintf("MySQL/MariaDB %s", sp.Addr),
			Version:          obs.ServerVersion,
			EvidenceState:    "classical_only",
			EvidenceKind:     "negotiated",
			EvidenceLabel:    "TLS Not Advertised (No CLIENT_SSL)",
			Method:           "MySQL Handshake v10 capability inspection",
			Source:           sp.Addr,
			Endpoint:         sp.Raw,
			CertVerifyStatus: "not_attempted",
			Confidence:       "high",
			Summary:          fmt.Sprintf("MySQL/MariaDB %s did not advertise CLIENT_SSL (0x0800) in Handshake v10.", obs.ServerVersion),
			EvidenceDetail:   fmt.Sprintf("mode=declined serverVersion=%s", obs.ServerVersion),
			Limitations:      "Reflects unauthenticated Handshake v10 capability advertisement only.",
			AlgorithmsFound:  []string{},
			Remediation:      "Configure TLS certificates on MySQL/MariaDB (require_secure_transport=ON) with OpenSSL 3.5+.",
		}
	}

	chromeStatus := evalChrome2027FromDERs(sp, obs.PeerCertDERs, obs.TLSSCTs)
	if obs.IsHybridMLKEM {
		return AuditFinding{
			ID:               id,
			Category:         "Live Endpoint (MySQL)",
			Name:             fmt.Sprintf("MySQL/MariaDB %s", sp.Addr),
			Version:          fmt.Sprintf("%s (%s)", obs.TLSVersion, obs.ServerVersion),
			EvidenceState:    "observed_live",
			EvidenceKind:     "negotiated",
			EvidenceLabel:    fmt.Sprintf("Observed Live (%s via SSLRequest)", obs.NegotiatedGroup),
			Method:           "MySQL Handshake v10 + SSLRequest + Go 1.27 TLS 1.3",
			Source:           sp.Addr,
			Endpoint:         sp.Raw,
			CertVerifyStatus: obs.CertVerifyStatus,
			Chrome2027Status: chromeStatus,
			Confidence:       "high",
			Summary:          fmt.Sprintf("MySQL/MariaDB %s negotiated %s with %s via SSLRequest (certVerify=%s).", obs.ServerVersion, obs.TLSVersion, obs.NegotiatedGroup, obs.CertVerifyStatus),
			EvidenceDetail:   fmt.Sprintf("mode=sslrequest serverVersion=%s cipher=%s group=%s certVerify=%s subject=%s", obs.ServerVersion, obs.CipherSuite, obs.NegotiatedGroup, obs.CertVerifyStatus, obs.LeafSubject),
			Limitations:      "Zero-credential single attempt; verify database client drivers also negotiate ML-KEM.",
			AlgorithmsFound:  []string{obs.NegotiatedGroup},
			Remediation:      "Hybrid ML-KEM confirmed on this MySQL/MariaDB endpoint.",
		}
	}

	return AuditFinding{
		ID:               id,
		Category:         "Live Endpoint (MySQL)",
		Name:             fmt.Sprintf("MySQL/MariaDB %s", sp.Addr),
		Version:          fmt.Sprintf("%s (%s)", obs.TLSVersion, obs.ServerVersion),
		EvidenceState:    "classical_only",
		EvidenceKind:     "negotiated",
		EvidenceLabel:    fmt.Sprintf("Classical Negotiated (%s)", obs.NegotiatedGroup),
		Method:           "MySQL Handshake v10 + SSLRequest + Go 1.27 TLS 1.3",
		Source:           sp.Addr,
		Endpoint:         sp.Raw,
		CertVerifyStatus: obs.CertVerifyStatus,
		Chrome2027Status: chromeStatus,
		Confidence:       "high",
		Summary:          fmt.Sprintf("MySQL/MariaDB %s negotiated classical %s (%s via SSLRequest).", obs.ServerVersion, obs.NegotiatedGroup, obs.TLSVersion),
		EvidenceDetail:   fmt.Sprintf("mode=sslrequest serverVersion=%s cipher=%s group=%s certVerify=%s subject=%s", obs.ServerVersion, obs.CipherSuite, obs.NegotiatedGroup, obs.CertVerifyStatus, obs.LeafSubject),
		Limitations:      "Single-attempt observation; check linked OpenSSL version and tls_version / tls_ciphersuites config.",
		AlgorithmsFound:  []string{obs.NegotiatedGroup},
		Remediation:      "Upgrade MySQL/MariaDB host OpenSSL to 3.5+ and ensure TLS 1.3 is enabled.",
	}
}

func executeStartTLSTarget(ctx context.Context, idx int, sp wire.TargetSpec, proto string) AuditFinding {
	upperProto := strings.ToUpper(proto)
	id := sanitizeID(fmt.Sprintf("live-%s-%d-%s", proto, idx+1, sp.Addr))
	var obs *wire.StartTLSObservation
	var err error
	if proto == "smtp" {
		obs, err = wire.ProbeSMTPStartTLS(ctx, sp)
	} else {
		obs, err = wire.ProbeIMAPStartTLS(ctx, sp)
	}

	cat := fmt.Sprintf("Live Endpoint (%s STARTTLS)", upperProto)
	if err != nil {
		mode := "error"
		if obs != nil && obs.ModeObserved != "" {
			mode = obs.ModeObserved
		}
		return AuditFinding{
			ID:               id,
			Category:         cat,
			Name:             fmt.Sprintf("%s STARTTLS %s", upperProto, sp.Addr),
			Version:          mode,
			EvidenceState:    "unknown",
			EvidenceKind:     "unknown",
			EvidenceLabel:    fmt.Sprintf("%s STARTTLS Probe Failed (%s)", upperProto, mode),
			Method:           fmt.Sprintf("%s STARTTLS + Go 1.27 TLS 1.3", upperProto),
			Source:           sp.Addr,
			Endpoint:         sp.Raw,
			CertVerifyStatus: "not_attempted",
			Confidence:       "low",
			Summary:          fmt.Sprintf("Could not complete %s STARTTLS handshake against %s (%s).", upperProto, sp.Addr, mode),
			EvidenceDetail:   err.Error(),
			Limitations:      "Pre-TLS plaintext exchange is unauthenticated; buffered-byte check detects only already-buffered pipelined plaintext, not all MITM downgrade attacks.",
			AlgorithmsFound:  []string{},
			Remediation:      fmt.Sprintf("Verify %s listener supports STARTTLS and check for middlebox/pipelining issues.", upperProto),
		}
	}

	if obs.ModeObserved == "preauth_unavailable" || obs.ModeObserved == "server_closed" {
		return AuditFinding{
			ID:               id,
			Category:         cat,
			Name:             fmt.Sprintf("%s STARTTLS %s", upperProto, sp.Addr),
			Version:          obs.ModeObserved,
			EvidenceState:    "unknown",
			EvidenceKind:     "unknown",
			EvidenceLabel:    fmt.Sprintf("%s STARTTLS Unavailable (%s)", upperProto, obs.ModeObserved),
			Method:           fmt.Sprintf("%s STARTTLS state inspection", upperProto),
			Source:           sp.Addr,
			Endpoint:         sp.Raw,
			CertVerifyStatus: "not_attempted",
			Confidence:       "medium",
			Summary:          fmt.Sprintf("%s endpoint returned %s; STARTTLS negotiation could not be tested on this session.", upperProto, obs.ModeObserved),
			EvidenceDetail:   fmt.Sprintf("mode=%s", obs.ModeObserved),
			Limitations:      "PREAUTH indicates an already-authenticated session where RFC 3501 prohibits STARTTLS; use implicit TLS (IMAPS 993) where applicable.",
			AlgorithmsFound:  []string{},
			Remediation:      "Prefer implicit TLS (e.g. IMAPS 993 / SMTPS 465) and verify with tls:// target.",
		}
	}

	if obs.ModeObserved == "declined" {
		return AuditFinding{
			ID:               id,
			Category:         cat,
			Name:             fmt.Sprintf("%s STARTTLS %s", upperProto, sp.Addr),
			Version:          "plaintext",
			EvidenceState:    "classical_only",
			EvidenceKind:     "negotiated",
			EvidenceLabel:    fmt.Sprintf("%s STARTTLS Not Advertised/Declined", upperProto),
			Method:           fmt.Sprintf("%s STARTTLS capability inspection", upperProto),
			Source:           sp.Addr,
			Endpoint:         sp.Raw,
			CertVerifyStatus: "not_attempted",
			Confidence:       "high",
			Summary:          fmt.Sprintf("%s endpoint did not advertise or declined STARTTLS upgrade.", upperProto),
			EvidenceDetail:   fmt.Sprintf("mode=declined err=%s", obs.ServerError),
			Limitations:      "Pre-TLS plaintext capability advertisement is unauthenticated and susceptible to active stripping on untrusted networks.",
			AlgorithmsFound:  []string{},
			Remediation:      fmt.Sprintf("Enable STARTTLS with TLS 1.3 + OpenSSL 3.5+ on %s (or migrate to implicit TLS on 465/993).", upperProto),
		}
	}

	chromeStatus := evalChrome2027FromDERs(sp, obs.PeerCertDERs, obs.TLSSCTs)
	if obs.IsHybridMLKEM {
		return AuditFinding{
			ID:               id,
			Category:         cat,
			Name:             fmt.Sprintf("%s STARTTLS %s", upperProto, sp.Addr),
			Version:          obs.TLSVersion,
			EvidenceState:    "observed_live",
			EvidenceKind:     "negotiated",
			EvidenceLabel:    fmt.Sprintf("Observed Live (%s via STARTTLS)", obs.NegotiatedGroup),
			Method:           fmt.Sprintf("%s STARTTLS + Go 1.27 TLS 1.3", upperProto),
			Source:           sp.Addr,
			Endpoint:         sp.Raw,
			CertVerifyStatus: obs.CertVerifyStatus,
			Chrome2027Status: chromeStatus,
			Confidence:       "high",
			Summary:          fmt.Sprintf("%s STARTTLS negotiated %s with %s (certVerify=%s).", upperProto, obs.TLSVersion, obs.NegotiatedGroup, obs.CertVerifyStatus),
			EvidenceDetail:   fmt.Sprintf("mode=starttls cipher=%s group=%s certVerify=%s subject=%s", obs.CipherSuite, obs.NegotiatedGroup, obs.CertVerifyStatus, obs.LeafSubject),
			Limitations:      "Reflects one zero-credential STARTTLS attempt; pre-TLS plaintext exchange is unauthenticated.",
			AlgorithmsFound:  []string{obs.NegotiatedGroup},
			Remediation:      fmt.Sprintf("Hybrid ML-KEM confirmed on %s STARTTLS.", upperProto),
		}
	}

	return AuditFinding{
		ID:               id,
		Category:         cat,
		Name:             fmt.Sprintf("%s STARTTLS %s", upperProto, sp.Addr),
		Version:          obs.TLSVersion,
		EvidenceState:    "classical_only",
		EvidenceKind:     "negotiated",
		EvidenceLabel:    fmt.Sprintf("Classical Negotiated (%s via STARTTLS)", obs.NegotiatedGroup),
		Method:           fmt.Sprintf("%s STARTTLS + Go 1.27 TLS 1.3", upperProto),
		Source:           sp.Addr,
		Endpoint:         sp.Raw,
		CertVerifyStatus: obs.CertVerifyStatus,
		Chrome2027Status: chromeStatus,
		Confidence:       "high",
		Summary:          fmt.Sprintf("%s STARTTLS negotiated classical %s (%s).", upperProto, obs.NegotiatedGroup, obs.TLSVersion),
		EvidenceDetail:   fmt.Sprintf("mode=starttls cipher=%s group=%s certVerify=%s subject=%s", obs.CipherSuite, obs.NegotiatedGroup, obs.CertVerifyStatus, obs.LeafSubject),
		Limitations:      "Single-attempt observation; verify linked OpenSSL version and TLS 1.3 group policy.",
		AlgorithmsFound:  []string{obs.NegotiatedGroup},
		Remediation:      fmt.Sprintf("Upgrade %s mail server OpenSSL to 3.5+ and enable TLS 1.3 hybrid ML-KEM groups.", upperProto),
	}
}

func executeGMTarget(ctx context.Context, idx int, sp wire.TargetSpec, gmCAPEM []byte) (AuditFinding, []string) {
	mode := tlcp.ModeTLCP
	idPrefix := "live-tlcp"
	cat := "Live Endpoint (GM/T TLCP)"
	if sp.Scheme == "gm-tls13" {
		mode = sp.GMMode
		if mode == "" {
			mode = tlcp.ModeRFC8998
		}
		idPrefix = "live-gm-tls13-" + mode
		if mode == tlcp.ModeSM2PQC {
			cat = "Live Endpoint (GM/T SM2+PQC)"
		} else {
			cat = "Live Endpoint (GM/T RFC 8998)"
		}
	}
	id := sanitizeID(fmt.Sprintf("%s-%d-%s", idPrefix, idx+1, sp.Addr))

	pinnedIP, port, err := wire.ResolvePinnedTarget(ctx, sp)
	if err != nil {
		return AuditFinding{
			ID:               id,
			Category:         cat,
			Name:             fmt.Sprintf("GM/T Endpoint %s (%s)", sp.Addr, mode),
			Version:          "probe_failed",
			EvidenceState:    "unknown",
			EvidenceKind:     "unknown",
			EvidenceLabel:    "GM/T Probe Blocked/Failed",
			Method:           fmt.Sprintf("Resolved-IP pinned GM/T %s probe", mode),
			Source:           sp.Addr,
			Endpoint:         sp.Raw,
			CertVerifyStatus: "not_attempted",
			Chrome2027Status: "unknown",
			Confidence:       "low",
			Summary:          fmt.Sprintf("GM/T %s probe to %s failed before handshake: %v", mode, sp.Addr, err),
			EvidenceDetail:   err.Error(),
			Limitations:      "No handshake completed.",
			AlgorithmsFound:  []string{},
			Remediation:      "Verify the target address, loopback boundary (--allow-non-loopback if remote), and service listener.",
		}, nil
	}

	verifyName := sp.SNI
	if verifyName == "" {
		verifyName = sp.Host
	}
	obs := tlcp.ProbeWithOptions(ctx, tlcp.ProbeOptions{
		DialHost:     sp.Host,
		PinnedIP:     pinnedIP,
		ServerName:   sp.SNI,
		VerifyName:   verifyName,
		Port:         port,
		Mode:         mode,
		CAPEM:        gmCAPEM,
		StrictVerify: sp.VerifyMode == "strict",
	})

	var certTerms []string
	collectCert := func(c *tlcp.CertSummary) {
		if c == nil {
			return
		}
		if c.Subject != "" {
			certTerms = append(certTerms, c.Subject)
		}
		if c.Issuer != "" {
			certTerms = append(certTerms, c.Issuer)
		}
	}
	collectCert(obs.SignCert)
	collectCert(obs.EncCert)
	collectCert(obs.LeafCert)

	certVerifyStatus := "not_attempted"
	if obs.AdapterMode == "cgo-tongsuo-ntls" {
		if obs.CertVerified {
			certVerifyStatus = "verified"
		} else if obs.Status != "probe_failed" && obs.Status != "not_tlcp" && obs.Status != "not_rfc8998" && obs.Status != "not_sm2_pqc" {
			certVerifyStatus = "unverified"
		}
	}

	// Build structured detail with cert subjects at the end so regex + literal redaction both cover them (Codex P1-8)
	detailParts := []string{
		fmt.Sprintf("mode=%s", mode),
		fmt.Sprintf("adapter=%s", obs.AdapterMode),
		fmt.Sprintf("status=%s", obs.Status),
	}
	if obs.TongsuoVersion != "" {
		detailParts = append(detailParts, "tongsuo="+obs.TongsuoVersion)
	}
	if obs.CipherSuite != "" {
		detailParts = append(detailParts, "cipher="+obs.CipherSuite)
	}
	if obs.NegotiatedGroup != "" {
		detailParts = append(detailParts, "group="+obs.NegotiatedGroup)
	}
	if obs.PeerSignatureAlg != "" {
		detailParts = append(detailParts, "sig="+obs.PeerSignatureAlg)
	}
	detailParts = append(detailParts, "certVerify="+certVerifyStatus)
	if obs.CertVerifyError != "" {
		detailParts = append(detailParts, "verifyErr="+obs.CertVerifyError)
	}
	if obs.SignCert != nil && obs.SignCert.Subject != "" {
		detailParts = append(detailParts, "sign_subject="+obs.SignCert.Subject)
	}
	if obs.EncCert != nil && obs.EncCert.Subject != "" {
		detailParts = append(detailParts, "enc_subject="+obs.EncCert.Subject)
	}
	if obs.LeafCert != nil && obs.LeafCert.Subject != "" {
		detailParts = append(detailParts, "leaf_subject="+obs.LeafCert.Subject)
	}
	detail := strings.Join(detailParts, " ")

	base := AuditFinding{
		ID:               id,
		Category:         cat,
		Name:             fmt.Sprintf("GM/T Endpoint %s (%s)", sp.Addr, mode),
		Version:          obs.ProtocolVersion,
		Source:           sp.Addr,
		Endpoint:         sp.Raw,
		CertVerifyStatus: certVerifyStatus,
		Chrome2027Status: "unknown", // Never infer Chrome Root Store trust from SM2/private CA verification (Codex P2-12)
		EvidenceDetail:   detail,
		Summary:          obs.Summary,
		AlgorithmsFound:  []string{},
	}

	switch obs.Status {
	case "sm2_pqc_handshake_verified", "sm2_pqc_handshake_unverified_cert":
		base.EvidenceState = "observed_live"
		base.EvidenceKind = "negotiated"
		base.EvidenceLabel = fmt.Sprintf("Observed Live GM+PQC (%s)", obs.NegotiatedGroup)
		base.Method = fmt.Sprintf("Live Tongsuo TLS 1.3 handshake (%dms, mode=%s)", obs.HandshakeMs, mode)
		base.Confidence = "high"
		base.AlgorithmsFound = []string{obs.NegotiatedGroup, obs.CipherSuite}
		base.Limitations = "Tongsuo 8.5.0 hybrid GM+PQC (curveSM2MLKEM768) is NOT RFC 8998 strict and NOT NIST IR 8547 / CNSA 2.0 compliant (SM2 is outside FIPS 203 classical pairings)."
		base.Remediation = "No KEX upgrade needed for Tongsuo GM+PQC interoperability; ensure certificate trust passes with --gm-ca-file if unverified."
		if obs.Status == "sm2_pqc_handshake_unverified_cert" {
			base.EvidenceLabel = fmt.Sprintf("Observed Live GM+PQC (%s · Unverified Cert)", obs.NegotiatedGroup)
			base.Confidence = "medium"
		}

	case "tlcp_full_handshake_verified", "tlcp_handshake_unverified_cert":
		base.EvidenceState = "classical_only"
		base.EvidenceKind = "negotiated"
		base.EvidenceLabel = fmt.Sprintf("Observed Live TLCP 1.1 (%s · Classical SM2)", obs.CipherSuite)
		base.Method = fmt.Sprintf("Live Tongsuo NTLS dual-cert handshake (%dms)", obs.HandshakeMs)
		base.Confidence = "high"
		base.AlgorithmsFound = []string{"TLCP-1.1", obs.CipherSuite, "SM2-DualCert"}
		base.Limitations = "GB/T 38636 TLCP 1.1 uses classical SM2 dual certificates (GM/T compliant, not quantum-resistant)."
		base.Remediation = "Keep TLCP 1.1 for domestic GM/T compliance where mandated; evaluate Tongsuo 8.5.0 TLS 1.3 curveSM2MLKEM768 or international X25519MLKEM768 for post-quantum transition."

	case "tlcp_server_hello_observed":
		base.EvidenceState = "classical_only"
		base.EvidenceKind = "advertised"
		base.EvidenceLabel = fmt.Sprintf("TLCP 1.1 ServerHello Observed (%s · Wire Probe)", obs.CipherSuite)
		base.Method = fmt.Sprintf("Pure-Go TLCP 1.1 ClientHello wire probe (%dms)", obs.HandshakeMs)
		base.Confidence = "medium"
		base.AlgorithmsFound = []string{"TLCP-1.1", obs.CipherSuite}
		base.Limitations = "Wire probe observed ServerHello and certificate count without completing SM2 cryptographic key exchange or trust validation."
		base.Remediation = "Build with `-tags tongsuo` (`scripts/build-tongsuo.sh` or `Dockerfile.tongsuo`) for full SM2 dual-certificate handshake and trust verification."

	case "rfc8998_handshake_verified", "rfc8998_handshake_unverified_cert":
		base.EvidenceState = "classical_only"
		base.EvidenceKind = "negotiated"
		base.EvidenceLabel = fmt.Sprintf("Observed Live RFC 8998 (%s · Classical SM2)", obs.CipherSuite)
		base.Method = fmt.Sprintf("Live Tongsuo RFC 8998 TLS 1.3 handshake (%dms)", obs.HandshakeMs)
		base.Confidence = "high"
		base.AlgorithmsFound = []string{"TLSv1.3", obs.CipherSuite, obs.NegotiatedGroup}
		base.Limitations = "IETF RFC 8998 uses classical curveSM2 key exchange (GM/T TLS 1.3 compliant, not quantum-resistant)."
		base.Remediation = "RFC 8998 satisfies modern single-cert GM/T TLS 1.3; enable curveSM2MLKEM768 (Tongsuo 8.5.0+) when peer support for hybrid PQC is ready."

	case "adapter_required":
		base.Version = "adapter_required"
		base.EvidenceState = "unknown"
		base.EvidenceKind = "unknown"
		base.EvidenceLabel = "Tongsuo CGO Adapter Required"
		base.Method = "Pure-Go static build (no CGO/Tongsuo linked)"
		base.Confidence = "low"
		base.Limitations = "Default CGO_ENABLED=0 static binary does not link libtongsuo."
		base.Remediation = "Build opt-in Tongsuo 8.5.0 binary via `./scripts/build-tongsuo.sh` or `docker build -f Dockerfile.tongsuo`."

	default:
		if base.Version == "" {
			base.Version = obs.Status
		}
		base.EvidenceState = "unknown"
		base.EvidenceKind = "unknown"
		base.EvidenceLabel = fmt.Sprintf("GM/T Probe Result: %s", obs.Status)
		base.Method = fmt.Sprintf("GM/T %s probe (%dms)", mode, obs.HandshakeMs)
		base.Confidence = "medium"
		base.Limitations = "Endpoint did not complete the requested GM/T handshake."
		base.Remediation = "Verify server listener protocol (TLCP 1.1 vs RFC 8998 vs curveSM2MLKEM768) and certificates."
	}

	return base, certTerms
}

func buildKernelCryptoFinding(kc *host.KernelCryptoObservation) AuditFinding {
	details := []string{
		"provenance=" + kc.Provenance,
		"blocks=" + strconv.Itoa(kc.BlocksParsed),
		"aes256=" + kc.AES256Status,
	}
	if len(kc.AES256Drivers) > 0 {
		details = append(details, "aes256Drivers="+strings.Join(kc.AES256Drivers, ","))
	}
	if len(kc.SHA384Drivers) > 0 {
		details = append(details, "sha384Drivers="+strings.Join(kc.SHA384Drivers, ","))
	}
	if len(kc.SHA512Drivers) > 0 {
		details = append(details, "sha512Drivers="+strings.Join(kc.SHA512Drivers, ","))
	}
	if kc.FailedSelftest > 0 {
		details = append(details, fmt.Sprintf("failedSelftestBlocks=%d", kc.FailedSelftest))
	}

	f := AuditFinding{
		ID:              "host-kernel-crypto",
		Category:        "Kernel Crypto",
		Name:            "Linux /proc/crypto Registrations",
		Version:         fmt.Sprintf("AES-256: %s (%d SHA-384 / %d SHA-512 drivers)", kc.AES256Status, len(kc.SHA384Drivers), len(kc.SHA512Drivers)),
		EvidenceState:   "unknown", // Observational context only; never asserts TLS runtime usage or CNSA/FIPS compliance
		EvidenceKind:    "binary_capability",
		EvidenceLabel:   fmt.Sprintf("Kernel Crypto Observed (%s)", kc.Provenance),
		Method:          "os.OpenRoot bounded read of /proc/crypto (selftest=passed, internal=no)",
		Source:          "/proc/crypto",
		Confidence:      "medium",
		Summary:         fmt.Sprintf("Observed %d registered kernel crypto blocks via %s (AES-256=%s; SHA-384 drivers=%d; SHA-512 drivers=%d). Kernel registrations are contextual evidence only and do not prove userspace TLS usage or FIPS/CNSA compliance.", kc.BlocksParsed, kc.Provenance, kc.AES256Status, len(kc.SHA384Drivers), len(kc.SHA512Drivers)),
		EvidenceDetail:  strings.Join(details, " · "),
		Limitations:     "Kernel /proc/crypto shows registered kernel implementations (which in containers reflect the shared host kernel unless masked), not whether userspace TLS services invoke them or hold FIPS 140-3 validation.",
		AlgorithmsFound: []string{},
		Remediation:     "Use this as symmetric/hash context alongside live --target TLS handshakes and library checks.",
	}
	em := report.DeriveEvidenceModel(&f)
	em.Asset.Type = "system_policy"
	em.Asset.Product = "linux-kernel-crypto"
	em.Capability.Status = "unknown"
	if kc.AES256Status == "available" {
		em.Capability.Status = "supported"
	}
	em.Activation.Status = "unknown"
	em.Verification.Status = "not_tested"
	em.PolicyResult = "unknown"
	f.EvidenceModel = em
	return f
}

func appendConfigLibraryMismatchAdvisories(rep *HostAuditReport, disc *host.DiscoveryResult) {
	if rep == nil || disc == nil {
		return
	}
	// Map config finding IDs to expected listening process comm names in the SAME namespace
	cfgToComms := map[string][]string{
		"config-nginx":    {"nginx"},
		"config-apache":   {"httpd", "apache2"},
		"config-haproxy":  {"haproxy"},
		"config-postgres": {"postgres", "postmaster"},
	}

	// Collect running listening processes that have fstat-verified mapped OpenSSL < 3.5 AND zero bundled PQ forks
	prePQCProcByComm := make(map[string]string)
	for _, l := range disc.Listeners {
		for _, owner := range l.Owners {
			lowHints := strings.ToLower(strings.Join(owner.CryptoHints, " "))
			if strings.Contains(lowHints, "boringssl") || strings.Contains(lowHints, "aws-lc") || strings.Contains(lowHints, "rustls") || strings.Contains(lowHints, "openssl-static-with-mlkem") {
				continue
			}
			for _, lib := range owner.CryptoLibs {
				if lib.ForkFamily == "openssl" && lib.EmbeddedVersion != "" && !semverAtLeast(lib.EmbeddedVersion, 3, 5, 0) {
					prePQCProcByComm[strings.ToLower(owner.Comm)] = fmt.Sprintf("%s (pid=%d, mapped OpenSSL %s)", owner.Comm, owner.PID, lib.EmbeddedVersion)
				}
			}
		}
	}
	if len(prePQCProcByComm) == 0 {
		return
	}

	var advisories []AuditFinding
	for _, f := range rep.Findings {
		comms, ok := cfgToComms[f.ID]
		if !ok || f.EvidenceKind != "configured" {
			continue
		}
		requestsMLKEM := false
		for _, alg := range f.AlgorithmsFound {
			if strings.Contains(strings.ToUpper(alg), "MLKEM") || strings.Contains(strings.ToUpper(alg), "ML-KEM") {
				requestsMLKEM = true
				break
			}
		}
		if !requestsMLKEM {
			continue
		}
		for _, comm := range comms {
			if procInfo, found := prePQCProcByComm[comm]; found {
				advisories = append(advisories, AuditFinding{
					ID:              sanitizeID("advisory-cfg-lib-" + comm),
					Category:        "Config vs Runtime Advisory",
					Name:            fmt.Sprintf("%s Config vs Mapped Library Advisory", comm),
					Version:         procInfo,
					EvidenceState:   "unknown", // Conservative advisory — upstream version string is NOT definitive proof of incompatibility (Codex P1-11)
					EvidenceKind:    "unknown",
					EvidenceLabel:   "Verify Live: Mapped OpenSSL < 3.5 Alongside ML-KEM Config",
					Method:          "Same-namespace static config + fstat-verified /proc/<pid>/maps correlation",
					Source:          f.Source,
					Confidence:      "medium",
					Summary:         fmt.Sprintf("Static config (%s) requests ML-KEM, while a running %s process in the same namespace maps an OpenSSL < 3.5 library (%s). Unless vendor backports or oqsprovider are active, the service may fail reload or silently fall back to classical KEX.", f.ID, comm, procInfo),
					EvidenceDetail:  fmt.Sprintf("configFinding=%s mappedProcess=%s", f.ID, procInfo),
					Limitations:     "Upstream OpenSSL version strings cannot exclude vendor backports, external providers (oqsprovider), or separate worker binaries; verify with a live handshake.",
					AlgorithmsFound: []string{},
					Remediation:     "Verify actual negotiated KEX via `updatetls probe --target` and confirm service config reload succeeds.",
				})
				break
			}
		}
	}
	rep.Findings = append(rep.Findings, advisories...)
}

func sanitizeID(s string) string {
	return strings.NewReplacer(":", "-", "[", "", "]", "", "/", "-", " ", "-", ".", "_").Replace(strings.ToLower(s))
}
