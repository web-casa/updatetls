package host

import (
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// CryptoPolicyBackendSummary holds parsed PQC posture from a single system crypto-policy backend file.
type CryptoPolicyBackendSummary struct {
	Backend             string   `json:"backend"`
	SourcePath          string   `json:"sourcePath"`
	GroupsExplicitlySet bool     `json:"groupsExplicitlySet,omitempty"`
	HybridKEXGroups     []string `json:"hybridKexGroups,omitempty"`
	PureKEXGroups       []string `json:"pureKexGroups,omitempty"`
	ClassicalKEXGroups  []string `json:"classicalKexGroups,omitempty"`
	PQCSigAlgs          []string `json:"pqcSigAlgs,omitempty"`
	SSHPQCKex           []string `json:"sshPqcKex,omitempty"`
}

// SystemCryptoPolicyResult captures RHEL/Fedora/SUSE crypto-policies or Ubuntu crypto-config posture
// read strictly from files via os.Root confinement (never executing update-crypto-policies).
type SystemCryptoPolicyResult struct {
	Framework         string                       `json:"framework"` // "crypto-policies" | "crypto-config"
	ActivePolicy      string                       `json:"activePolicy"`
	BasePolicy        string                       `json:"basePolicy,omitempty"`
	Subpolicies       []string                     `json:"subpolicies,omitempty"`
	SourcePath        string                       `json:"sourcePath"`
	OpenSSLTLSState   string                       `json:"opensslTlsState"` // "pqc_enabled" | "classical_pinned" | "unspecified" | "unknown"
	OpenSSLPQCGroups  []string                     `json:"opensslPqcGroups,omitempty"`
	OpenSSLPQCSigAlgs []string                     `json:"opensslPqcSigAlgs,omitempty"`
	SSHPQCKex         []string                     `json:"sshPqcKex,omitempty"`
	Backends          []CryptoPolicyBackendSummary `json:"backends,omitempty"`
	Warnings          []string                     `json:"warnings,omitempty"`
}

var (
	pqcKEMTokenRe = regexp.MustCompile(`(?i)ml[-_]?kem|kyber|sntrup|frodo|hqc`)
	pqcSigTokenRe = regexp.MustCompile(`(?i)ml[-_]?dsa|slh[-_]?dsa|sphincs|falcon|fn[-_]?dsa`)
	classicalRe   = regexp.MustCompile(`(?i)x25519|x448|secp\d+|p\d{3}|nistp\d+|ed25519|ed448|rsa|pss|bp\d+|ecdsa|ffdhe\d+`)
)

// InspectSystemCryptoPolicy reads /etc/crypto-policies (RHEL/Rocky/Alma/Fedora/openSUSE)
// or /var/lib/crypto-config (Ubuntu 26.04+) strictly via a retained os.Root handle so
// symlinks cannot escape hostRootDir and files are validated via f.Stat() on the opened descriptor.
func InspectSystemCryptoPolicy(hostRootDir string) *SystemCryptoPolicyResult {
	rootPath := "/"
	if strings.TrimSpace(hostRootDir) != "" {
		rootPath = filepath.Clean(hostRootDir)
	}
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return nil
	}
	defer root.Close()

	stateText, stateOk, warn := readConfinedRootFile(root, "/etc/crypto-policies/state/current", 64*1024)
	if stateOk {
		active := firstNonEmptyLine(stateText)
		if active != "" {
			parts := splitNonEmpty(active, ":")
			res := &SystemCryptoPolicyResult{
				Framework:       "crypto-policies",
				ActivePolicy:    active,
				SourcePath:      "/etc/crypto-policies/state/current",
				OpenSSLTLSState: "unknown",
			}
			if len(parts) > 0 {
				res.BasePolicy = parts[0]
				if len(parts) > 1 {
					res.Subpolicies = parts[1:]
				}
			}
			if warn != "" {
				res.Warnings = append(res.Warnings, warn)
			}

			// Parse OpenSSL backend (key source of truth on EL9/EL10/Fedora/SUSE)
			if osslText, ok, w := readConfinedRootFile(root, "/etc/crypto-policies/back-ends/opensslcnf.config", 256*1024); ok {
				b := ParseOpenSSLCnfBackend(osslText, "/etc/crypto-policies/back-ends/opensslcnf.config")
				res.Backends = append(res.Backends, b)
				res.OpenSSLPQCGroups = append(append([]string{}, b.HybridKEXGroups...), b.PureKEXGroups...)
				res.OpenSSLPQCSigAlgs = append([]string{}, b.PQCSigAlgs...)
				switch {
				case len(res.OpenSSLPQCGroups) > 0:
					res.OpenSSLTLSState = "pqc_enabled"
				case b.GroupsExplicitlySet:
					res.OpenSSLTLSState = "classical_pinned"
				default:
					res.OpenSSLTLSState = "unspecified"
				}
			} else if w != "" {
				res.Warnings = append(res.Warnings, w)
			}

			// Parse OpenSSH server/client backends
			for _, pair := range []struct {
				name string
				path string
			}{
				{"opensshserver", "/etc/crypto-policies/back-ends/opensshserver.config"},
				{"openssh", "/etc/crypto-policies/back-ends/openssh.config"},
			} {
				if sshText, ok, w := readConfinedRootFile(root, pair.path, 256*1024); ok {
					b := ParseOpenSSHPolicyBackend(sshText, pair.name, pair.path)
					res.Backends = append(res.Backends, b)
					for _, k := range b.SSHPQCKex {
						if !containsStr(res.SSHPQCKex, k) {
							res.SSHPQCKex = append(res.SSHPQCKex, k)
						}
					}
				} else if w != "" {
					res.Warnings = append(res.Warnings, w)
				}
			}

			// Parse GnuTLS backend (optional informational evidence)
			if gnuText, ok, w := readConfinedRootFile(root, "/etc/crypto-policies/back-ends/gnutls.config", 256*1024); ok {
				b := ParseGnuTLSPolicyBackend(gnuText, "/etc/crypto-policies/back-ends/gnutls.config")
				res.Backends = append(res.Backends, b)
			} else if w != "" {
				res.Warnings = append(res.Warnings, w)
			}

			return res
		}
	}

	// Fallback: Ubuntu 26.04+ crypto-config (/var/lib/crypto-config/profiles/current symlink -> profile dir)
	if profileRel, ok, w := resolveInRoot(root, "/var/lib/crypto-config/profiles/current"); ok {
		dirFile, openErr := root.Open(profileRel)
		if openErr == nil {
			defer dirFile.Close()
			if st, stErr := dirFile.Stat(); stErr == nil && st.IsDir() {
				profileName := path.Base(profileRel)
				res := &SystemCryptoPolicyResult{
					Framework:       "crypto-config",
					ActivePolicy:    profileName,
					BasePolicy:      profileName,
					SourcePath:      "/var/lib/crypto-config/profiles/current",
					OpenSSLTLSState: "unspecified",
				}
				if w != "" {
					res.Warnings = append(res.Warnings, w)
				}
				// Confine openssl.conf.d entries through the SAME os.Root handle (Codex P1-2)
				osslDirRel := path.Join(profileRel, "openssl.conf.d")
				if osslDir, dErr := root.Open(osslDirRel); dErr == nil {
					defer osslDir.Close()
					if entries, rErr := osslDir.ReadDir(64); rErr == nil {
						sort.Slice(entries, func(i, j int) bool {
							return entries[i].Name() < entries[j].Name()
						})
						for _, e := range entries {
							if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
								continue
							}
							entryAbs := "/" + path.Join(osslDirRel, e.Name())
							confText, cOk, cWarn := readConfinedRootFile(root, entryAbs, 256*1024)
							if cWarn != "" {
								res.Warnings = append(res.Warnings, cWarn)
							}
							if !cOk {
								continue
							}
							parsed := ParseOpenSSLCnfBackend(confText, "/var/lib/crypto-config/profiles/current/openssl.conf.d/"+e.Name())
							if parsed.GroupsExplicitlySet || len(parsed.HybridKEXGroups) > 0 || len(parsed.PureKEXGroups) > 0 {
								res.Backends = append(res.Backends, parsed)
								res.OpenSSLPQCGroups = append(res.OpenSSLPQCGroups, parsed.HybridKEXGroups...)
								res.OpenSSLPQCGroups = append(res.OpenSSLPQCGroups, parsed.PureKEXGroups...)
								if len(res.OpenSSLPQCGroups) > 0 {
									res.OpenSSLTLSState = "pqc_enabled"
								} else if parsed.GroupsExplicitlySet {
									res.OpenSSLTLSState = "classical_pinned"
								}
							}
						}
					}
				}
				return res
			}
		}
	}

	return nil
}

// ParseOpenSSLCnfBackend parses OpenSSL crypto-policies backend snippets such as:
//   Groups = *?X25519MLKEM768:?x25519_mlkem768/*X25519:secp256r1:...
//   SignatureAlgorithms = ?mldsa44:?mldsa65:...
func ParseOpenSSLCnfBackend(text, sourcePath string) CryptoPolicyBackendSummary {
	out := CryptoPolicyBackendSummary{
		Backend:    "opensslcnf",
		SourcePath: sourcePath,
	}
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])

		switch strings.ToLower(key) {
		case "groups", "curves":
			out.GroupsExplicitlySet = true
			for _, tok := range splitPolicyTokens(val, ":/, \t") {
				if pqcKEMTokenRe.MatchString(tok) {
					if classicalRe.MatchString(tok) {
						if !containsStr(out.HybridKEXGroups, tok) {
							out.HybridKEXGroups = append(out.HybridKEXGroups, tok)
						}
					} else {
						if !containsStr(out.PureKEXGroups, tok) {
							out.PureKEXGroups = append(out.PureKEXGroups, tok)
						}
					}
				} else if !containsStr(out.ClassicalKEXGroups, tok) {
					out.ClassicalKEXGroups = append(out.ClassicalKEXGroups, tok)
				}
			}
		case "signaturealgorithms":
			for _, tok := range splitPolicyTokens(val, ":, \t") {
				if pqcSigTokenRe.MatchString(tok) && !containsStr(out.PQCSigAlgs, tok) {
					out.PQCSigAlgs = append(out.PQCSigAlgs, tok)
				}
			}
		}
	}
	return out
}

// ParseOpenSSHPolicyBackend extracts PQC KexAlgorithms from openssh/opensshserver crypto-policies backends.
func ParseOpenSSHPolicyBackend(text, backendName, sourcePath string) CryptoPolicyBackendSummary {
	out := CryptoPolicyBackendSummary{
		Backend:    backendName,
		SourcePath: sourcePath,
	}
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		low := strings.ToLower(line)
		var val string
		if strings.HasPrefix(low, "kexalgorithms") {
			val = strings.TrimSpace(line[len("kexalgorithms"):])
			val = strings.TrimLeft(val, "= \t")
		} else if idx := strings.Index(low, "-okexalgorithms="); idx >= 0 {
			rest := line[idx+len("-okexalgorithms="):]
			fields := strings.Fields(rest)
			if len(fields) > 0 {
				val = fields[0]
			}
		}
		if val == "" {
			continue
		}
		val = strings.Trim(val, "\"'")
		for _, tok := range splitPolicyTokens(val, ",") {
			if pqcKEMTokenRe.MatchString(tok) && !containsStr(out.SSHPQCKex, tok) {
				out.SSHPQCKex = append(out.SSHPQCKex, tok)
			}
		}
	}
	return out
}

// ParseGnuTLSPolicyBackend extracts PQC group tokens from GnuTLS crypto-policies backend.
func ParseGnuTLSPolicyBackend(text, sourcePath string) CryptoPolicyBackendSummary {
	out := CryptoPolicyBackendSummary{
		Backend:    "gnutls",
		SourcePath: sourcePath,
	}
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.Contains(strings.ToLower(line), "group") && !pqcKEMTokenRe.MatchString(line) {
			continue
		}
		for _, tok := range splitPolicyTokens(line, ":,= \t") {
			clean := strings.TrimPrefix(strings.TrimPrefix(tok, "+"), "GROUP-")
			if strings.HasPrefix(tok, "-") {
				continue // disabled token
			}
			if pqcKEMTokenRe.MatchString(clean) {
				if classicalRe.MatchString(clean) {
					if !containsStr(out.HybridKEXGroups, clean) {
						out.HybridKEXGroups = append(out.HybridKEXGroups, clean)
					}
				} else if !containsStr(out.PureKEXGroups, clean) {
					out.PureKEXGroups = append(out.PureKEXGroups, clean)
				}
			}
		}
	}
	return out
}

func splitPolicyTokens(val, seps string) []string {
	var out []string
	parts := strings.FieldsFunc(val, func(r rune) bool {
		return strings.ContainsRune(seps, r)
	})
	for _, p := range parts {
		tok := strings.TrimSpace(strings.TrimLeft(p, "*?"))
		if tok != "" {
			out = append(out, tok)
		}
	}
	return out
}

func firstNonEmptyLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		t := strings.TrimSpace(line)
		if t != "" {
			return t
		}
	}
	return ""
}

func splitNonEmpty(s, sep string) []string {
	var out []string
	for _, p := range strings.Split(s, sep) {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

// resolveInRoot resolves absPath strictly inside os.Root (max 8 symlink hops), re-rooting
// legitimate absolute policy symlinks (e.g. /usr/share/crypto-policies/DEFAULT/opensslcnf.config)
// inside root while rejecting any relative path traversal ("..") that would escape root (Codex P1-2).
func resolveInRoot(root *os.Root, absPath string) (string, bool, string) {
	cleaned := path.Clean("/" + filepath.ToSlash(absPath))
	rel := strings.TrimPrefix(cleaned, "/")
	if rel == "" || rel == "." {
		return "", false, ""
	}

	const maxHops = 8
	for hop := 0; hop < maxHops; hop++ {
		if rel == "" || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
			return "", false, fmt.Sprintf("rejected escaping path at %s", absPath)
		}
		info, err := root.Lstat(rel)
		if err != nil {
			// os.Root returns an error if an intermediate directory symlink escapes root
			if strings.Contains(strings.ToLower(err.Error()), "escapes") {
				return "", false, fmt.Sprintf("rejected escaping symlink at %s", absPath)
			}
			return "", false, ""
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return rel, true, ""
		}
		target, rErr := root.Readlink(rel)
		if rErr != nil {
			return "", false, ""
		}
		targetSlash := filepath.ToSlash(target)
		if strings.HasPrefix(targetSlash, "/") {
			// Re-root absolute symlink target inside os.Root (standard RHEL crypto-policies layout)
			rel = strings.TrimPrefix(path.Clean(targetSlash), "/")
		} else {
			joined := path.Clean(path.Join(path.Dir(rel), targetSlash))
			if joined == ".." || strings.HasPrefix(joined, "../") {
				return "", false, fmt.Sprintf("rejected escaping relative symlink at %s", absPath)
			}
			rel = strings.TrimPrefix(joined, "/")
		}
	}
	return "", false, fmt.Sprintf("symlink loop exceeded %d hops at %s", maxHops, absPath)
}

// readConfinedRootFile resolves absPath inside root, opens it ONCE via root.Open (kernel openat2/O_BENEATH),
// validates f.Stat().Mode().IsRegular() on the opened descriptor (zero TOCTOU), and reads up to maxBytes.
func readConfinedRootFile(root *os.Root, absPath string, maxBytes int64) (string, bool, string) {
	rel, ok, warn := resolveInRoot(root, absPath)
	if !ok {
		return "", false, warn
	}
	f, err := root.Open(rel)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "escapes") {
			return "", false, fmt.Sprintf("rejected escaping symlink at %s", absPath)
		}
		return "", false, warn
	}
	defer f.Close()
	st, stErr := f.Stat()
	if stErr != nil || !st.Mode().IsRegular() {
		return "", false, warn
	}
	b, rErr := io.ReadAll(io.LimitReader(f, maxBytes))
	if rErr != nil {
		return "", false, warn
	}
	return string(b), true, warn
}
