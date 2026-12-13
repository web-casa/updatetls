package report

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

var (
	ipv4Pattern            = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	underscoredIPv4Pattern = regexp.MustCompile(`\b(?:\d{1,3}_){3}\d{1,3}\b`)
	// Match both full and compressed IPv6 (including leading/trailing "::" and IPv4-mapped "::ffff:10.0.0.1")
	// without relying on \b which fails on ":" boundaries; validated with netip.ParseAddr in replaceIP.
	ipv6Pattern = regexp.MustCompile(`(?i)(?:^|[^0-9a-f:])((?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?:\.\d{1,3}){0,3})(?:[^0-9a-f:]|$)`)
	// subject= / sign_subject= / enc_subject= / leaf_subject= / issuer= tail in EvidenceDetail (Pi P1-2 + Codex P1-8).
	// Matches to end-of-line so crafted semicolons or spaces inside CN/O/OU can never escape redaction.
	certSubjectPattern = regexp.MustCompile(`(?i)\b((?:sign_|enc_|leaf_)?(?:subject|issuer))=[^\r\n]*`)
	// Scrub local OS user home directory names (/home/<user>, /Users/<user>, C:\Users\<user>) in full redaction mode (v2.6 P0/P2).
	// Two RE2-safe patterns: first captures multi-word macOS/Windows usernames followed by a path separator,
	// second captures single-token bare home paths without over-consuming trailing tokens.
	userHomePathSlashPattern = regexp.MustCompile(`(?i)([a-z]:[\\/]+Users[\\/]+|/Users/|/home/)([^\s/\\,;:'"\[\]\)]+(?: [^\s/\\=,;:'"\[\]\)]+)*)([\\/])`)
	userHomePathBarePattern  = regexp.MustCompile(`(?i)([a-z]:[\\/]+Users[\\/]+|/Users/|/home/)([^\s/\\,;:'"\[\]\)]+)`)
	windowsUNCPattern        = regexp.MustCompile(`\\\\[A-Za-z0-9._-]+\\[^\s,;:'"\[\]\)]+`)
	windowsSIDPattern        = regexp.MustCompile(`\bS-1-5-21-\d+-\d+-\d+(?:-\d+)?\b`)
	systemdUnitKVPattern     = regexp.MustCompile(`\bunit=([A-Za-z0-9_.@:-]+)`)
	procKVPattern            = regexp.MustCompile(`\b(?:proc|process|comm)=([A-Za-z0-9_.@:-]+)`)
)

// standardInfraAllowlist lists well-known infrastructure daemons/runtimes whose names
// are needed for PQC remediation guidance and are preserved under --redact-strict.
var standardInfraAllowlist = map[string]bool{
	"nginx": true, "openresty": true, "tengine": true, "angie": true,
	"caddy": true, "haproxy": true, "envoy": true, "traefik": true,
	"apache2": true, "httpd": true, "lsws": true, "lshttpd": true, "openlitespeed": true, "ols": true,
	"sshd": true, "ssh": true, "openssh": true,
	"postgresql": true, "postgres": true, "mysql": true, "mysqld": true, "mariadb": true, "mariadbd": true,
	"redis": true, "redis-server": true, "valkey": true, "valkey-server": true, "mongod": true, "clickhouse": true,
	"postfix": true, "dovecot": true, "exim": true, "exim4": true, "sendmail": true,
	"named": true, "bind9": true, "unbound": true, "coredns": true, "systemd-resolved": true,
	"node": true, "nodejs": true, "python": true, "python3": true, "java": true, "dotnet": true, "ruby": true, "perl": true, "go": true,
	"php-fpm": true, "gunicorn": true, "uvicorn": true, "puma": true,
	"docker": true, "dockerd": true, "containerd": true, "podman": true, "kubelet": true, "kube-apiserver": true, "etcd": true,
	"systemd": true, "cloudflared": true, "stunnel": true, "stunnel4": true, "openvpn": true, "wireguard": true, "tailscaled": true,
	"frps": true, "frpc": true, "vault": true, "consul": true, "nomad": true, "minio": true, "nats-server": true,
	"rabbitmq": true, "beam.smp": true, "prometheus": true, "grafana": true, "chronyd": true, "ntpd": true,
	"rsyslogd": true, "cron": true, "crond": true, "updatetls": true,
}

func isStandardInfraName(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || strings.HasPrefix(s, "[redacted-") {
		return true
	}
	for _, suf := range []string{".service", ".socket", ".timer", ".scope", ".target", ".slice"} {
		s = strings.TrimSuffix(s, suf)
	}
	if at := strings.IndexByte(s, '@'); at > 0 {
		s = s[:at]
	}
	if standardInfraAllowlist[s] {
		return true
	}
	// Normalize common versioned names like python3.12, php8.2-fpm, node24, postgres16
	if strings.HasPrefix(s, "python") || strings.HasPrefix(s, "php") && strings.HasSuffix(s, "-fpm") {
		return true
	}
	return false
}

func isBenignLoopbackOrAny(raw string) bool {
	if addr, err := netip.ParseAddr(raw); err == nil {
		u := addr.Unmap()
		return u.IsLoopback() || u.IsUnspecified()
	}
	return false
}

// replaceIDToken replaces sanToken in an ID only on exact delimiter boundaries (^, $, -, _)
// so shorter prefixes like 10_24_88_9 never corrupt 10_24_88_90 (Pi P1-3).
func replaceIDToken(id, sanToken, replacement string) string {
	if sanToken == "" || sanToken == replacement || !strings.Contains(id, sanToken) {
		return id
	}
	var out strings.Builder
	i := 0
	for i < len(id) {
		idx := strings.Index(id[i:], sanToken)
		if idx < 0 {
			out.WriteString(id[i:])
			break
		}
		start := i + idx
		end := start + len(sanToken)
		leftOK := start == 0 || id[start-1] == '-' || id[start-1] == '_'
		rightOK := end == len(id) || id[end] == '-' || id[end] == '_'
		if leftOK && rightOK {
			out.WriteString(id[i:start])
			out.WriteString(replacement)
			i = end
		} else {
			out.WriteString(id[i : start+1])
			i = start + 1
		}
	}
	return out.String()
}

// ApplyRedaction scrubs identifying fields BEFORE rendering JSON, CBOM, Markdown, HTML, or stdout.
// mode="host" redacts only the OS hostname (backward compatible with --redact-host).
// mode="full" deterministically replaces hostname, non-loopback IPs, explicit SNIs/target hostnames,
// and certificate subjects with stable pseudonyms so redacted before/after reports remain diffable.
// mode="strict" applies all "full" redactions plus deterministic anonymization of non-allowlisted
// custom systemd unit names and listening process names.
func ApplyRedaction(r *HostAuditReport, mode string, sensitiveIdentifiers []string) {
	if r == nil {
		return
	}
	origHost := r.Hostname
	sanitizedHost := strings.NewReplacer(":", "-", "[", "", "]", "", "/", "-", " ", "-", ".", "_").Replace(strings.ToLower(origHost))
	switch mode {
	case "host":
		r.RedactionMode = "host"
		r.Hostname = "[REDACTED-HOST]"
		if r.AssetIdentity != nil {
			r.AssetIdentity.Redacted = true
		}
		if origHost != "" && origHost != "unknown-host" {
			scrubLiteral(r, origHost, "[REDACTED-HOST]")
			scrubIDLiteral(r, sanitizedHost, "redacted-host")
		}
		return
	case "full", "strict":
		r.RedactionMode = "full"
		r.Hostname = "[REDACTED-HOST]"
		if r.AssetIdentity != nil {
			r.AssetIdentity.Redacted = true
		}
		r.PrivacyBoundary = "Zero telemetry, redacted shareable mode (--redact). Note: OS versions, installed software versions, and port topology may still be identifying."

		ipMap := make(map[string]string)
		ipIDMap := make(map[string]string)
		nextIP := 1
		registerIP := func(m string) (string, string) {
			if tok, ok := ipMap[m]; ok {
				return tok, ipIDMap[m]
			}
			idx := nextIP
			nextIP++
			tok := fmt.Sprintf("[REDACTED-IP-%d]", idx)
			idTok := fmt.Sprintf("redacted-ip-%d", idx)
			ipMap[m] = tok
			ipIDMap[m] = idTok
			return tok, idTok
		}
		replaceIP := func(s string) string {
			// Match IPv6 first so IPv4-mapped IPv6 (::ffff:10.0.0.1) is redacted as a single IPv6 token.
			for {
				loc := ipv6Pattern.FindStringSubmatchIndex(s)
				if loc == nil {
					break
				}
				changed := false
				var sb strings.Builder
				last := 0
				for _, m := range ipv6Pattern.FindAllStringSubmatchIndex(s, -1) {
					if len(m) < 4 {
						continue
					}
					candStart, candEnd := m[2], m[3]
					cand := s[candStart:candEnd]
					if _, parseErr := netip.ParseAddr(cand); parseErr == nil && !isBenignLoopbackOrAny(cand) {
						tok, _ := registerIP(cand)
						sb.WriteString(s[last:candStart])
						sb.WriteString(tok)
						last = candEnd
						changed = true
					}
				}
				if !changed {
					break
				}
				sb.WriteString(s[last:])
				s = sb.String()
				break
			}
			s = ipv4Pattern.ReplaceAllStringFunc(s, func(m string) string {
				if isBenignLoopbackOrAny(m) {
					return m
				}
				tok, _ := registerIP(m)
				return tok
			})
			return s
		}

		if origHost != "" && origHost != "unknown-host" {
			scrubLiteral(r, origHost, "[REDACTED-HOST]")
			scrubIDLiteral(r, sanitizedHost, "redacted-host")
		}

		// Sort sensitive identifiers (SNIs + target hostnames) by descending length to avoid prefix mangling
		cleanIDs := make([]string, 0, len(sensitiveIdentifiers))
		seenID := make(map[string]bool)
		for _, raw := range sensitiveIdentifiers {
			v := strings.TrimSpace(raw)
			if v == "" || seenID[v] {
				continue
			}
			seenID[v] = true
			cleanIDs = append(cleanIDs, v)
		}
		sort.SliceStable(cleanIDs, func(i, j int) bool {
			if len(cleanIDs[i]) != len(cleanIDs[j]) {
				return len(cleanIDs[i]) > len(cleanIDs[j])
			}
			return cleanIDs[i] < cleanIDs[j]
		})
		for idx, ident := range cleanIDs {
			scrubLiteral(r, ident, fmt.Sprintf("[REDACTED-SNI-%d]", idx+1))
			sanIdent := strings.NewReplacer(":", "-", "[", "", "]", "", "/", "-", " ", "-", ".", "_").Replace(strings.ToLower(ident))
			scrubIDLiteral(r, sanIdent, fmt.Sprintf("redacted-sni-%d", idx+1))
		}

		r.NamespaceNote = redactUserHomePaths(replaceIP(r.NamespaceNote))
		for i := range r.ImportedSources {
			r.ImportedSources[i].SourceAsset = redactUserHomePaths(replaceIP(r.ImportedSources[i].SourceAsset))
		}
		for i := range r.ListenersFound {
			r.ListenersFound[i] = redactUserHomePaths(replaceIP(r.ListenersFound[i]))
		}
		for i := range r.Warnings {
			r.Warnings[i] = redactUserHomePaths(replaceIP(r.Warnings[i]))
		}
		for i := range r.Findings {
			f := &r.Findings[i]
			f.ID = redactUserHomePaths(replaceIP(f.ID))
			f.Name = redactUserHomePaths(replaceIP(f.Name))
			f.Version = redactUserHomePaths(replaceIP(f.Version))
			f.Source = redactUserHomePaths(replaceIP(f.Source))
			f.Endpoint = redactUserHomePaths(replaceIP(f.Endpoint))
			f.Summary = redactUserHomePaths(replaceIP(f.Summary))
			f.EvidenceDetail = redactUserHomePaths(redactCertSubjects(replaceIP(f.EvidenceDetail)))
			f.Limitations = redactUserHomePaths(replaceIP(f.Limitations))
			f.Remediation = redactUserHomePaths(replaceIP(f.Remediation))
			if f.EvidenceModel != nil {
				f.EvidenceModel.Asset.Product = redactUserHomePaths(replaceIP(f.EvidenceModel.Asset.Product))
				f.EvidenceModel.Asset.Runtime = redactUserHomePaths(replaceIP(f.EvidenceModel.Asset.Runtime))
				f.EvidenceModel.Asset.ServiceID = redactUserHomePaths(replaceIP(f.EvidenceModel.Asset.ServiceID))
			}
		}

		// Deterministic descending-length, boundary-aware ID redaction (Pi P1-3 + Codex P1-1)
		rawIPs := make([]string, 0, len(ipIDMap))
		for rawIP := range ipIDMap {
			rawIPs = append(rawIPs, rawIP)
		}
		sort.Slice(rawIPs, func(i, j int) bool {
			if len(rawIPs[i]) != len(rawIPs[j]) {
				return len(rawIPs[i]) > len(rawIPs[j])
			}
			return rawIPs[i] < rawIPs[j]
		})
		redactIDIPs := func(id string) string {
			for _, rawIP := range rawIPs {
				sanIP := strings.NewReplacer(":", "-", ".", "_").Replace(strings.ToLower(rawIP))
				id = replaceIDToken(id, sanIP, ipIDMap[rawIP])
			}
			id = underscoredIPv4Pattern.ReplaceAllStringFunc(id, func(m string) string {
				dotIP := strings.ReplaceAll(m, "_", ".")
				if isBenignLoopbackOrAny(dotIP) {
					return m
				}
				_, idTok := registerIP(dotIP)
				return idTok
			})
			return id
		}
		for i := range r.Findings {
			r.Findings[i].ID = redactIDIPs(r.Findings[i].ID)
			if r.Findings[i].EvidenceModel != nil && r.Findings[i].EvidenceModel.Asset.ServiceID != "" {
				r.Findings[i].EvidenceModel.Asset.ServiceID = redactIDIPs(r.Findings[i].EvidenceModel.Asset.ServiceID)
			}
		}
		if r.MiPing != nil {
			for i := range r.MiPing.Tracks {
				r.MiPing.Tracks[i].Detail = redactUserHomePaths(replaceIP(r.MiPing.Tracks[i].Detail))
			}
			for i := range r.MiPing.Controls {
				c := &r.MiPing.Controls[i]
				c.Summary = redactUserHomePaths(replaceIP(c.Summary))
				c.GapReason = redactUserHomePaths(replaceIP(c.GapReason))
				c.ManualNote = redactUserHomePaths(replaceIP(c.ManualNote))
				for j := range c.EvidenceIDs {
					c.EvidenceIDs[j] = redactIDIPs(redactUserHomePaths(c.EvidenceIDs[j]))
				}
			}
		}
		if r.Xinchuang != nil {
			scrubSlice := func(s []string) {
				for i := range s {
					s[i] = redactUserHomePaths(replaceIP(s[i]))
				}
			}
			r.Xinchuang.CPUVendor = redactUserHomePaths(replaceIP(r.Xinchuang.CPUVendor))
			r.Xinchuang.CPUModel = redactUserHomePaths(replaceIP(r.Xinchuang.CPUModel))
			scrubSlice(r.Xinchuang.CPUFlagsGM)
			scrubSlice(r.Xinchuang.SM2Drivers)
			scrubSlice(r.Xinchuang.SM3Drivers)
			scrubSlice(r.Xinchuang.SM4Drivers)
			scrubSlice(r.Xinchuang.ZUCDrivers)
			scrubSlice(r.Xinchuang.SM4HWAccel)
			scrubSlice(r.Xinchuang.PKCS11Modules)
			scrubSlice(r.Xinchuang.SDFMiddleware)
			scrubSlice(r.Xinchuang.PCIAccelerators)
			scrubSlice(r.Xinchuang.Notes)
		}
		if mode == "strict" {
			applyStrictRedaction(r)
		}
	default:
		if r.RedactionMode == "" {
			r.RedactionMode = "none"
		}
	}
}

func replaceCaseInsensitive(s, needle, replacement string) string {
	if needle == "" || needle == replacement {
		return s
	}
	lowS := strings.ToLower(s)
	lowN := strings.ToLower(needle)
	if !strings.Contains(lowS, lowN) {
		return s
	}
	var out strings.Builder
	i := 0
	for i < len(s) {
		idx := strings.Index(lowS[i:], lowN)
		if idx < 0 {
			out.WriteString(s[i:])
			break
		}
		out.WriteString(s[i : i+idx])
		out.WriteString(replacement)
		i += idx + len(needle)
	}
	return out.String()
}

func isWordChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

// replaceWordBoundary replaces needle with replacement only on non-alphanumeric boundaries
// so short custom process names (e.g. "api", "db", "sec") never corrupt prose words ("capability", "openssl").
func replaceWordBoundary(s, needle, replacement string) string {
	if needle == "" || needle == replacement || !strings.Contains(s, needle) {
		return s
	}
	var out strings.Builder
	i := 0
	for i < len(s) {
		idx := strings.Index(s[i:], needle)
		if idx < 0 {
			out.WriteString(s[i:])
			break
		}
		start := i + idx
		end := start + len(needle)
		leftOK := start == 0 || !isWordChar(s[start-1])
		rightOK := end == len(s) || !isWordChar(s[end])
		if leftOK && rightOK {
			out.WriteString(s[i:start])
			out.WriteString(replacement)
			i = end
		} else {
			out.WriteString(s[i : start+1])
			i = start + 1
		}
	}
	return out.String()
}

func scrubLiteral(r *HostAuditReport, needle, replacement string) {
	scrubWithFunc(r, func(s string) string {
		return replaceCaseInsensitive(s, needle, replacement)
	})
}

func scrubWordLiteral(r *HostAuditReport, needle, replacement string) {
	scrubWithFunc(r, func(s string) string {
		return replaceWordBoundary(s, needle, replacement)
	})
}

func scrubWithFunc(r *HostAuditReport, rep func(string) string) {
	r.NamespaceNote = rep(r.NamespaceNote)
	for i := range r.ImportedSources {
		r.ImportedSources[i].SourceAsset = rep(r.ImportedSources[i].SourceAsset)
	}
	for i := range r.ListenersFound {
		r.ListenersFound[i] = rep(r.ListenersFound[i])
	}
	for i := range r.Warnings {
		r.Warnings[i] = rep(r.Warnings[i])
	}
	for i := range r.Findings {
		f := &r.Findings[i]
		f.Name = rep(f.Name)
		f.Version = rep(f.Version)
		f.Source = rep(f.Source)
		f.Endpoint = rep(f.Endpoint)
		f.Summary = rep(f.Summary)
		f.EvidenceDetail = rep(f.EvidenceDetail)
		f.Limitations = rep(f.Limitations)
		f.Remediation = rep(f.Remediation)
		if f.EvidenceModel != nil {
			f.EvidenceModel.Asset.Product = rep(f.EvidenceModel.Asset.Product)
			f.EvidenceModel.Asset.Runtime = rep(f.EvidenceModel.Asset.Runtime)
			f.EvidenceModel.Asset.ServiceID = rep(f.EvidenceModel.Asset.ServiceID)
		}
	}
	if r.MiPing != nil {
		for i := range r.MiPing.Tracks {
			r.MiPing.Tracks[i].Detail = rep(r.MiPing.Tracks[i].Detail)
		}
		for i := range r.MiPing.Controls {
			c := &r.MiPing.Controls[i]
			c.Summary = rep(c.Summary)
			c.GapReason = rep(c.GapReason)
			c.ManualNote = rep(c.ManualNote)
		}
	}
	if r.Xinchuang != nil {
		scrubSlice := func(s []string) {
			for i := range s {
				s[i] = rep(s[i])
			}
		}
		r.Xinchuang.CPUVendor = rep(r.Xinchuang.CPUVendor)
		r.Xinchuang.CPUModel = rep(r.Xinchuang.CPUModel)
		scrubSlice(r.Xinchuang.CPUFlagsGM)
		scrubSlice(r.Xinchuang.SM2Drivers)
		scrubSlice(r.Xinchuang.SM3Drivers)
		scrubSlice(r.Xinchuang.SM4Drivers)
		scrubSlice(r.Xinchuang.ZUCDrivers)
		scrubSlice(r.Xinchuang.SM4HWAccel)
		scrubSlice(r.Xinchuang.PKCS11Modules)
		scrubSlice(r.Xinchuang.SDFMiddleware)
		scrubSlice(r.Xinchuang.PCIAccelerators)
		scrubSlice(r.Xinchuang.Notes)
	}
}

func scrubIDLiteral(r *HostAuditReport, needle, replacement string) {
	if needle == "" || needle == replacement {
		return
	}
	for i := range r.Findings {
		r.Findings[i].ID = replaceIDToken(r.Findings[i].ID, needle, replacement)
		if r.Findings[i].EvidenceModel != nil && r.Findings[i].EvidenceModel.Asset.ServiceID != "" {
			r.Findings[i].EvidenceModel.Asset.ServiceID = replaceIDToken(r.Findings[i].EvidenceModel.Asset.ServiceID, needle, replacement)
		}
	}
	if r.MiPing != nil {
		for i := range r.MiPing.Controls {
			for j := range r.MiPing.Controls[i].EvidenceIDs {
				r.MiPing.Controls[i].EvidenceIDs[j] = replaceIDToken(r.MiPing.Controls[i].EvidenceIDs[j], needle, replacement)
			}
		}
	}
}

func redactCertSubjects(s string) string {
	return certSubjectPattern.ReplaceAllString(s, "${1}=[REDACTED-CERT]")
}

func redactUserHomePaths(s string) string {
	s = userHomePathSlashPattern.ReplaceAllString(s, "${1}[REDACTED-USER]${3}")
	s = userHomePathBarePattern.ReplaceAllString(s, "${1}[REDACTED-USER]")
	s = windowsUNCPattern.ReplaceAllString(s, `\\[REDACTED-UNC]`)
	s = windowsSIDPattern.ReplaceAllString(s, `[REDACTED-SID]`)
	return s
}

func applyStrictRedaction(r *HostAuditReport) {
	r.RedactionMode = "strict"
	r.PrivacyBoundary = "Zero telemetry, strict redacted shareable mode (--redact-strict). Custom systemd units and non-standard listening process names are deterministically anonymized."

	unitSet := make(map[string]bool)
	procSet := make(map[string]bool)

	collectText := func(s string) {
		for _, m := range systemdUnitKVPattern.FindAllStringSubmatch(s, -1) {
			if len(m) >= 2 && !isStandardInfraName(m[1]) {
				unitSet[m[1]] = true
			}
		}
		for _, m := range procKVPattern.FindAllStringSubmatch(s, -1) {
			if len(m) >= 2 && !isStandardInfraName(m[1]) {
				procSet[m[1]] = true
			}
		}
	}

	for _, w := range r.Warnings {
		collectText(w)
	}
	for _, f := range r.Findings {
		collectText(f.EvidenceDetail)
		collectText(f.Summary)
		collectText(f.Source)
		collectText(f.Name)
		if f.EvidenceModel != nil {
			svc := strings.TrimSpace(f.EvidenceModel.Asset.ServiceID)
			if svc != "" && (strings.HasSuffix(svc, ".service") || strings.HasSuffix(svc, ".socket") || strings.HasSuffix(svc, ".timer") || strings.HasSuffix(svc, ".scope")) {
				if !isStandardInfraName(svc) {
					unitSet[svc] = true
				}
			}
			if f.EvidenceModel.Asset.Type == "process" {
				prod := strings.TrimSpace(f.EvidenceModel.Asset.Product)
				// Skip descriptive titles (e.g. "Deleted Crypto Library Still Mapped (...)") that aren't bare process names.
				if prod != "" && !strings.Contains(prod, " ") && !isStandardInfraName(prod) {
					procSet[prod] = true
				}
			}
		}
	}

	type redPair struct {
		raw      string
		tok      string
		idTok    string
		sanToken string
	}
	buildPairs := func(set map[string]bool, prefix, idPrefix string) []redPair {
		names := make([]string, 0, len(set))
		for k := range set {
			names = append(names, k)
		}
		// Assign indices in deterministic lexicographical order for stable before/after diffing.
		sort.Strings(names)
		pairs := make([]redPair, 0, len(names))
		san := strings.NewReplacer(":", "-", "[", "", "]", "", "/", "-", " ", "-", ".", "_")
		for idx, name := range names {
			pairs = append(pairs, redPair{
				raw:      name,
				tok:      fmt.Sprintf("[%s-%d]", prefix, idx+1),
				idTok:    fmt.Sprintf("%s-%d", idPrefix, idx+1),
				sanToken: san.Replace(strings.ToLower(name)),
			})
		}
		// Apply replacements longest-first to avoid prefix mangling.
		sort.SliceStable(pairs, func(i, j int) bool {
			if len(pairs[i].raw) != len(pairs[j].raw) {
				return len(pairs[i].raw) > len(pairs[j].raw)
			}
			return pairs[i].raw < pairs[j].raw
		})
		return pairs
	}

	for _, p := range buildPairs(unitSet, "REDACTED-UNIT", "redacted-unit") {
		scrubWordLiteral(r, p.raw, p.tok)
		scrubIDLiteral(r, p.sanToken, p.idTok)
	}
	for _, p := range buildPairs(procSet, "REDACTED-PROC", "redacted-proc") {
		scrubWordLiteral(r, p.raw, p.tok)
		scrubIDLiteral(r, p.sanToken, p.idTok)
	}
}
