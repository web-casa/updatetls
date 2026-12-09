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
	ipv6Pattern            = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\b`)
	// subject= is always the final field in EvidenceDetail; match to end-of-line so spaces inside CN/O/OU never leak (Pi P1-2).
	certSubjectPattern = regexp.MustCompile(`subject=[^\r\n]*`)
)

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
		if origHost != "" && origHost != "unknown-host" {
			scrubLiteral(r, origHost, "[REDACTED-HOST]")
			scrubIDLiteral(r, sanitizedHost, "redacted-host")
		}
		return
	case "full":
		r.RedactionMode = "full"
		r.Hostname = "[REDACTED-HOST]"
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
			s = ipv4Pattern.ReplaceAllStringFunc(s, func(m string) string {
				if isBenignLoopbackOrAny(m) {
					return m
				}
				tok, _ := registerIP(m)
				return tok
			})
			s = ipv6Pattern.ReplaceAllStringFunc(s, func(m string) string {
				if isBenignLoopbackOrAny(m) {
					return m
				}
				if !strings.Contains(m, "::") && strings.Count(m, ":") < 3 {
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

		for i := range r.ListenersFound {
			r.ListenersFound[i] = replaceIP(r.ListenersFound[i])
		}
		for i := range r.Warnings {
			r.Warnings[i] = replaceIP(r.Warnings[i])
		}
		for i := range r.Findings {
			f := &r.Findings[i]
			f.Name = replaceIP(f.Name)
			f.Version = replaceIP(f.Version)
			f.Source = replaceIP(f.Source)
			f.Endpoint = replaceIP(f.Endpoint)
			f.Summary = replaceIP(f.Summary)
			f.EvidenceDetail = redactCertSubjects(replaceIP(f.EvidenceDetail))
			f.Limitations = replaceIP(f.Limitations)
		}

		// Deterministic descending-length, boundary-aware ID redaction (Pi P1-3)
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
		for i := range r.Findings {
			id := r.Findings[i].ID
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
			r.Findings[i].ID = id
		}
	default:
		if r.RedactionMode == "" {
			r.RedactionMode = "none"
		}
	}
}

func scrubLiteral(r *HostAuditReport, needle, replacement string) {
	if needle == "" || needle == replacement {
		return
	}
	rep := func(s string) string {
		return strings.ReplaceAll(s, needle, replacement)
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
	}
}

func scrubIDLiteral(r *HostAuditReport, needle, replacement string) {
	if needle == "" || needle == replacement {
		return
	}
	for i := range r.Findings {
		r.Findings[i].ID = replaceIDToken(r.Findings[i].ID, needle, replacement)
	}
}

func redactCertSubjects(s string) string {
	return certSubjectPattern.ReplaceAllString(s, "subject=[REDACTED-CERT]")
}
