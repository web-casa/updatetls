package cfgparse

import (
	"bufio"
	"fmt"
	"path/filepath"
	"strings"
)

// DaemonTLSConfigResult summarizes bounded, traversal-safe static TLS findings for Caddy, Apache HTTPD, or HAProxy.
type DaemonTLSConfigResult struct {
	Daemon             string   `json:"daemon"` // "caddy" | "apache" | "haproxy"
	RootDir            string   `json:"rootDir"`
	FilesInspected     []string `json:"filesInspected"`
	Directives         []string `json:"directives"`
	IncompleteIncludes []string `json:"incompleteIncludes,omitempty"`
	HasExplicitMLKEM   bool     `json:"hasExplicitMlKem"`
	HasLegacyCurveLock bool     `json:"hasLegacyCurveLock"`
	HasTLS13Disabled   bool     `json:"hasTls13Disabled"`
}

// ParseCaddyConfig inspects /etc/caddy/Caddyfile via os.OpenRoot for legacy `curves` pinning or `protocols` restrictions.
func ParseCaddyConfig(rootDir, entryRel string) (*DaemonTLSConfigResult, error) {
	if rootDir == "" {
		rootDir = "/etc/caddy"
	}
	if entryRel == "" {
		entryRel = "Caddyfile"
	}
	reader, err := OpenSafeRoot(rootDir)
	if err != nil {
		return nil, err
	}
	defer reader.Close()

	data, err := reader.ReadFileBounded(entryRel, 0)
	if err != nil {
		return nil, fmt.Errorf("caddy config %s not readable under %s: %w", entryRel, rootDir, err)
	}
	res := &DaemonTLSConfigResult{
		Daemon:         "caddy",
		RootDir:        reader.RootDir,
		FilesInspected: []string{entryRel},
	}

	sc := bufio.NewScanner(strings.NewReader(string(data)))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(stripHashComment(sc.Text()))
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := strings.ToLower(fields[0])
		val := strings.Join(fields[1:], " ")
		up := strings.ToUpper(val)
		switch key {
		case "import":
			res.IncompleteIncludes = append(res.IncompleteIncludes, fmt.Sprintf("unexpanded Caddy import at %s:%d (%s)", entryRel, lineNo, val))
		case "curves":
			res.Directives = append(res.Directives, fmt.Sprintf("%s:%d curves %s", entryRel, lineNo, val))
			if strings.Contains(up, "MLKEM") {
				res.HasExplicitMLKEM = true
			} else {
				res.HasLegacyCurveLock = true
			}
		case "protocols":
			res.Directives = append(res.Directives, fmt.Sprintf("%s:%d protocols %s", entryRel, lineNo, val))
			// Caddy syntax: protocols <min> [max] — if max is explicitly tls1.2, TLS 1.3 is disabled.
			if len(fields) >= 3 && strings.EqualFold(fields[2], "tls1.2") {
				res.HasTLS13Disabled = true
			}
		}
	}
	res.IncompleteIncludes = append(res.IncompleteIncludes, reader.IncompleteIncludes...)
	return res, nil
}

// ParseApacheConfig inspects bounded Apache HTTPD SSL config files inside /etc/apache2 or /etc/httpd via os.OpenRoot.
func ParseApacheConfig(rootDir string) (*DaemonTLSConfigResult, error) {
	if rootDir == "" {
		rootDir = "/etc/apache2"
	}
	reader, err := OpenSafeRoot(rootDir)
	if err != nil {
		return nil, err
	}
	defer reader.Close()

	candidates := []string{
		"mods-enabled/ssl.conf",
		"conf.d/ssl.conf",
		"extra/httpd-ssl.conf",
	}
	for _, pat := range []string{"sites-enabled/*.conf", "conf.d/*.conf"} {
		if matches, gErr := reader.GlobInsideRoot(pat, ""); gErr == nil {
			candidates = append(candidates, matches...)
		}
	}

	seen := map[string]bool{}
	res := &DaemonTLSConfigResult{
		Daemon:  "apache",
		RootDir: reader.RootDir,
	}

	for _, rel := range candidates {
		rel = filepath.ToSlash(strings.TrimPrefix(filepath.Clean(rel), "/"))
		if seen[rel] {
			continue
		}
		seen[rel] = true
		// Only read files that actually exist under root so missing optional paths don't spam IncompleteIncludes
		if _, sErr := reader.root.Stat(rel); sErr != nil {
			continue
		}
		data, rErr := reader.ReadFileBounded(rel, 0)
		if rErr != nil {
			continue
		}
		res.FilesInspected = append(res.FilesInspected, rel)
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		lineNo := 0
		for sc.Scan() {
			lineNo++
			line := strings.TrimSpace(stripHashComment(sc.Text()))
			if line == "" {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			key := strings.ToLower(fields[0])
			val := strings.Join(fields[1:], " ")
			up := strings.ToUpper(val)
			switch key {
			case "include", "includeoptional":
				res.IncompleteIncludes = append(res.IncompleteIncludes, fmt.Sprintf("unexpanded Apache %s at %s:%d (%s)", fields[0], filepath.Base(rel), lineNo, val))
			case "sslprotocol":
				res.Directives = append(res.Directives, fmt.Sprintf("%s:%d SSLProtocol %s", filepath.Base(rel), lineNo, val))
				if apacheSSLProtocolDisablesTLS13(fields[1:]) {
					res.HasTLS13Disabled = true
				}
			case "sslopensslconfcmd":
				if len(fields) >= 3 && (strings.EqualFold(fields[1], "Groups") || strings.EqualFold(fields[1], "Curves")) {
					res.Directives = append(res.Directives, fmt.Sprintf("%s:%d SSLOpenSSLConfCmd %s", filepath.Base(rel), lineNo, val))
					if strings.Contains(up, "MLKEM") {
						res.HasExplicitMLKEM = true
					} else {
						res.HasLegacyCurveLock = true
					}
				}
			}
		}
	}
	if len(res.FilesInspected) == 0 {
		return nil, fmt.Errorf("no apache SSL configs found under %s", rootDir)
	}
	res.IncompleteIncludes = append(res.IncompleteIncludes, reader.IncompleteIncludes...)
	return res, nil
}

// ParseHAProxyConfig inspects /etc/haproxy/haproxy.cfg via os.OpenRoot for TLS curves/options directives.
func ParseHAProxyConfig(rootDir, entryRel string) (*DaemonTLSConfigResult, error) {
	if rootDir == "" {
		rootDir = "/etc/haproxy"
	}
	if entryRel == "" {
		entryRel = "haproxy.cfg"
	}
	reader, err := OpenSafeRoot(rootDir)
	if err != nil {
		return nil, err
	}
	defer reader.Close()

	data, err := reader.ReadFileBounded(entryRel, 0)
	if err != nil {
		return nil, fmt.Errorf("haproxy config %s not readable under %s: %w", entryRel, rootDir, err)
	}
	res := &DaemonTLSConfigResult{
		Daemon:         "haproxy",
		RootDir:        reader.RootDir,
		FilesInspected: []string{entryRel},
	}

	sc := bufio.NewScanner(strings.NewReader(string(data)))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(stripHashComment(sc.Text()))
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := strings.ToLower(fields[0])
		val := strings.Join(fields[1:], " ")
		up := strings.ToUpper(val)
		switch key {
		case "ssl-default-bind-curves", "ssl-default-server-curves":
			res.Directives = append(res.Directives, fmt.Sprintf("%s:%d %s %s", entryRel, lineNo, key, val))
			if strings.Contains(up, "MLKEM") {
				res.HasExplicitMLKEM = true
			} else {
				res.HasLegacyCurveLock = true
			}
		case "ssl-default-bind-options":
			res.Directives = append(res.Directives, fmt.Sprintf("%s:%d %s %s", entryRel, lineNo, key, val))
			if strings.Contains(up, "NO-TLSV13") || strings.Contains(up, "SSL-MAX-VER TLSV1.2") {
				res.HasTLS13Disabled = true
			}
		case "bind":
			// Inline bind ... ssl ... curves X25519:P-256
			for idx := 0; idx < len(fields)-1; idx++ {
				if strings.EqualFold(fields[idx], "curves") {
					cval := fields[idx+1]
					res.Directives = append(res.Directives, fmt.Sprintf("%s:%d bind curves %s", entryRel, lineNo, cval))
					if strings.Contains(strings.ToUpper(cval), "MLKEM") {
						res.HasExplicitMLKEM = true
					} else {
						res.HasLegacyCurveLock = true
					}
				}
			}
		}
	}
	res.IncompleteIncludes = append(res.IncompleteIncludes, reader.IncompleteIncludes...)
	return res, nil
}

func stripHashComment(s string) string {
	if idx := strings.IndexByte(s, '#'); idx >= 0 {
		return s[:idx]
	}
	return s
}

// apacheSSLProtocolDisablesTLS13 returns true if an Apache SSLProtocol directive explicitly disables TLS 1.3
// (e.g. "all -TLSv1.3") or sets an explicit allowlist omitting TLSv1.3 (e.g. "TLSv1.2" or "+TLSv1.2").
func apacheSSLProtocolDisablesTLS13(tokens []string) bool {
	if len(tokens) == 0 {
		return false
	}
	hasAll := false
	hasTLS13 := false
	hasExplicitNegTLS13 := false
	hasExplicitPositive := false
	for _, raw := range tokens {
		tok := strings.ToUpper(strings.TrimSpace(raw))
		switch tok {
		case "ALL", "+ALL":
			hasAll = true
		case "-TLSV1.3":
			hasExplicitNegTLS13 = true
		case "TLSV1.3", "+TLSV1.3":
			hasTLS13 = true
			hasExplicitPositive = true
		default:
			if tok != "" && !strings.HasPrefix(tok, "-") {
				hasExplicitPositive = true
			}
		}
	}
	if hasExplicitNegTLS13 {
		return true
	}
	if hasExplicitPositive && !hasAll && !hasTLS13 {
		return true
	}
	return false
}
