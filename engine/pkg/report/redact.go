package report

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	ipv4Pattern            = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	underscoredIPv4Pattern = regexp.MustCompile(`\b(?:\d{1,3}_){3}\d{1,3}\b`)
	ipv6Pattern            = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\b`)
)

// ApplyRedaction scrubs identifying fields BEFORE rendering JSON, CBOM, Markdown, HTML, or stdout.
// mode="host" redacts only the OS hostname (backward compatible with --redact-host).
// mode="full" deterministically replaces hostname, non-loopback IPs, explicit SNIs, and cert subjects
// with stable pseudonyms so redacted before/after reports remain diffable.
func ApplyRedaction(r *HostAuditReport, mode string, explicitSNIs []string) {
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
				if m == "127.0.0.1" || m == "0.0.0.0" {
					return m
				}
				tok, _ := registerIP(m)
				return tok
			})
			s = ipv6Pattern.ReplaceAllStringFunc(s, func(m string) string {
				if m == "::1" || m == "::" {
					return m
				}
				// Avoid mangling timestamps like 19:05:37 or MAC/version tokens without ::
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
		for idx, sni := range explicitSNIs {
			sni = strings.TrimSpace(sni)
			if sni != "" {
				scrubLiteral(r, sni, fmt.Sprintf("[REDACTED-SNI-%d]", idx+1))
				sanSNI := strings.NewReplacer(":", "-", "[", "", "]", "", "/", "-", " ", "-", ".", "_").Replace(strings.ToLower(sni))
				scrubIDLiteral(r, sanSNI, fmt.Sprintf("redacted-sni-%d", idx+1))
			}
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
			f.Source = replaceIP(f.Source)
			f.Endpoint = replaceIP(f.Endpoint)
			f.Summary = replaceIP(f.Summary)
			f.EvidenceDetail = redactCertSubjects(replaceIP(f.EvidenceDetail))
			f.Limitations = replaceIP(f.Limitations)
		}
		// Scrub sanitized IP/host tokens inside Finding.ID deterministically (Codex P0-1)
		for i := range r.Findings {
			id := r.Findings[i].ID
			for rawIP, idTok := range ipIDMap {
				sanIP := strings.NewReplacer(":", "-", ".", "_").Replace(strings.ToLower(rawIP))
				if sanIP != "" {
					id = strings.ReplaceAll(id, sanIP, idTok)
				}
			}
			// Also catch any underscore-encoded non-loopback IPv4 remaining in ID
			id = underscoredIPv4Pattern.ReplaceAllStringFunc(id, func(m string) string {
				dotIP := strings.ReplaceAll(m, "_", ".")
				if dotIP == "127.0.0.1" || dotIP == "0.0.0.0" {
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
		r.Findings[i].ID = strings.ReplaceAll(r.Findings[i].ID, needle, replacement)
	}
}

var certSubjectPattern = regexp.MustCompile(`subject=[^\s;]+`)

func redactCertSubjects(s string) string {
	return certSubjectPattern.ReplaceAllString(s, "subject=[REDACTED-CERT]")
}
