package host

import (
	"bufio"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
)

const (
	maxPkgDBBytes = 32 * 1024 * 1024 // 32 MiB read cap for /var/lib/dpkg/status or apk db
)

// InstalledCryptoPkg describes a crypto/TLS-relevant package discovered from the OS package database.
type InstalledCryptoPkg struct {
	Ecosystem string `json:"ecosystem"` // "dpkg" | "apk" | "rpm"
	Name      string `json:"name"`
	Version   string `json:"version"`
	Source    string `json:"source"`
}

func isTrackedCryptoPkg(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return false
	}
	exact := map[string]bool{
		"openssl":        true,
		"openssl-libs":   true,
		"libssl3":        true,
		"libssl3t64":     true,
		"libssl4":        true,
		"libssl1.1":      true,
		"libcrypto3":     true,
		"libcrypto4":     true,
		"openssh-server": true,
		"openssh":        true,
		"nginx":          true,
		"nginx-core":     true,
		"nginx-full":     true,
		"apache2":        true,
		"httpd":          true,
		"haproxy":        true,
		"caddy":          true,
		"gnutls":         true,
		"libgnutls30":    true,
		"libgnutls30t64": true,
		"nss":            true,
		"libnss3":        true,
		"wolfssl":        true,
		"tongsuo":        true,
		"gmssl":          true,
	}
	if exact[low] {
		return true
	}
	return isPostgresServerPkg(low)
}

// isPostgresServerPkg matches PostgreSQL server packages strictly (postgresql, postgresql-server, postgresql-17, postgresql-18)
// without matching extensions/helpers such as postgresql-18-jit or postgresql-client-18 (Codex P2-6).
func isPostgresServerPkg(low string) bool {
	if low == "postgresql" || low == "postgresql-server" {
		return true
	}
	if !strings.HasPrefix(low, "postgresql-") {
		return false
	}
	suffix := strings.TrimPrefix(low, "postgresql-")
	if suffix == "" {
		return false
	}
	for i := 0; i < len(suffix); i++ {
		if suffix[i] < '0' || suffix[i] > '9' {
			return false
		}
	}
	return true
}

// ParseDpkgStatus parses Debian/Ubuntu /var/lib/dpkg/status content strictly read-only in pure Go.
func ParseDpkgStatus(r io.Reader, source string) []InstalledCryptoPkg {
	sc := bufio.NewScanner(io.LimitReader(r, maxPkgDBBytes))
	sc.Buffer(make([]byte, 32*1024), 512*1024)

	var out []InstalledCryptoPkg
	seen := map[string]bool{}
	var pkgName, pkgStatus, pkgVer string
	flush := func() {
		if pkgName != "" && strings.Contains(pkgStatus, "install ok installed") && isTrackedCryptoPkg(pkgName) {
			key := pkgName + "@" + pkgVer
			if !seen[key] {
				seen[key] = true
				out = append(out, InstalledCryptoPkg{
					Ecosystem: "dpkg",
					Name:      pkgName,
					Version:   pkgVer,
					Source:    source,
				})
			}
		}
		pkgName, pkgStatus, pkgVer = "", "", ""
	}

	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "Package:") {
			pkgName = strings.TrimSpace(strings.TrimPrefix(line, "Package:"))
		} else if strings.HasPrefix(line, "Status:") {
			pkgStatus = strings.TrimSpace(strings.TrimPrefix(line, "Status:"))
		} else if strings.HasPrefix(line, "Version:") {
			pkgVer = strings.TrimSpace(strings.TrimPrefix(line, "Version:"))
		}
	}
	flush()
	sortPkgs(out)
	return out
}

// ParseApkInstalled parses Alpine Linux /lib/apk/db/installed strictly read-only in pure Go.
func ParseApkInstalled(r io.Reader, source string) []InstalledCryptoPkg {
	sc := bufio.NewScanner(io.LimitReader(r, maxPkgDBBytes))
	sc.Buffer(make([]byte, 32*1024), 512*1024)

	var out []InstalledCryptoPkg
	seen := map[string]bool{}
	var pkgName, pkgVer string
	flush := func() {
		if pkgName != "" && isTrackedCryptoPkg(pkgName) {
			key := pkgName + "@" + pkgVer
			if !seen[key] {
				seen[key] = true
				out = append(out, InstalledCryptoPkg{
					Ecosystem: "apk",
					Name:      pkgName,
					Version:   pkgVer,
					Source:    source,
				})
			}
		}
		pkgName, pkgVer = "", ""
	}

	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "P:") {
			pkgName = strings.TrimSpace(strings.TrimPrefix(line, "P:"))
		} else if strings.HasPrefix(line, "V:") {
			pkgVer = strings.TrimSpace(strings.TrimPrefix(line, "V:"))
		}
	}
	flush()
	sortPkgs(out)
	return out
}

// ParseRPMQueryOutput parses output of `rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\n'`.
func ParseRPMQueryOutput(raw string) []InstalledCryptoPkg {
	var out []InstalledCryptoPkg
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) != 2 {
			continue
		}
		name := strings.TrimSpace(parts[0])
		ver := strings.TrimSpace(parts[1])
		if isTrackedCryptoPkg(name) {
			key := name + "@" + ver
			if !seen[key] {
				seen[key] = true
				out = append(out, InstalledCryptoPkg{
					Ecosystem: "rpm",
					Name:      name,
					Version:   ver,
					Source:    "rpm -qa",
				})
			}
		}
	}
	sortPkgs(out)
	return out
}

// DiscoverLocalPureGoPackages reads dpkg or apk package databases directly without executing external commands.
func DiscoverLocalPureGoPackages() []InstalledCryptoPkg {
	return DiscoverLocalPureGoPackagesAt("")
}

// DiscoverLocalPureGoPackagesAt reads dpkg or apk package databases confined inside hostRoot (or "/" when empty).
func DiscoverLocalPureGoPackagesAt(hostRoot string) []InstalledCryptoPkg {
	base := strings.TrimSpace(hostRoot)
	if base == "" || base == "/" {
		if f, err := os.Open("/var/lib/dpkg/status"); err == nil {
			defer f.Close()
			if st, sErr := f.Stat(); sErr == nil && st.Mode().IsRegular() {
				return ParseDpkgStatus(f, "/var/lib/dpkg/status")
			}
		}
		if f, err := os.Open("/lib/apk/db/installed"); err == nil {
			defer f.Close()
			if st, sErr := f.Stat(); sErr == nil && st.Mode().IsRegular() {
				return ParseApkInstalled(f, "/lib/apk/db/installed")
			}
		}
		return nil
	}

	root, err := os.OpenRoot(base)
	if err != nil {
		return nil
	}
	defer root.Close()

	if f, err := root.Open("var/lib/dpkg/status"); err == nil {
		defer f.Close()
		if st, sErr := f.Stat(); sErr == nil && st.Mode().IsRegular() {
			return ParseDpkgStatus(f, "/var/lib/dpkg/status")
		}
	}
	if f, err := root.Open("lib/apk/db/installed"); err == nil {
		defer f.Close()
		if st, sErr := f.Stat(); sErr == nil && st.Mode().IsRegular() {
			return ParseApkInstalled(f, "/lib/apk/db/installed")
		}
	}
	return nil
}

// ExtractLeadingSemver strips Debian epochs (e.g. "1:10.0p2-7") and extracts (major, minor, ok).
func ExtractLeadingSemver(ver string) (int, int, bool) {
	s := strings.TrimSpace(ver)
	if idx := strings.IndexByte(s, ':'); idx >= 0 && idx < 4 {
		s = s[idx+1:]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return 0, 0, false
	}
	maj, err1 := strconv.Atoi(leadingDigits(parts[0]))
	min, err2 := strconv.Atoi(leadingDigits(parts[1]))
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return maj, min, true
}

func leadingDigits(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}

func sortPkgs(list []InstalledCryptoPkg) {
	sort.Slice(list, func(i, j int) bool {
		if list[i].Name != list[j].Name {
			return list[i].Name < list[j].Name
		}
		return list[i].Version < list[j].Version
	})
}
