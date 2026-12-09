package report

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	ipv4Pattern = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	ipv6Pattern = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\b`)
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
	switch mode {
	case "host":
		r.RedactionMode = "host"
		r.Hostname = "[REDACTED-HOST]"
		if origHost != "" && origHost != "unknown-host" {
			scrubLiteral(r, origHost, "[REDACTED-HOST]")
		}
		return
	case "full":
		r.RedactionMode = "full"
		r.Hostname = "[REDACTED-HOST]"
		r.PrivacyBoundary = "Zero telemetry, redacted shareable mode (--redact). Note: OS versions, installed software versions, and port topology may still be identifying."

		ipMap := make(map[string]string)
		nextIP := 1
		replaceIP := func(s string) string {
			s = ipv4Pattern.ReplaceAllStringFunc(s, func(m string) string {
				if m == "127.0.0.1" || m == "0.0.0.0" {
					return m
				}
				if tok, ok := ipMap[m]; ok {
					return tok
				}
				tok := fmt.Sprintf("[REDACTED-IP-%d]", nextIP)
				nextIP++
				ipMap[m] = tok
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
				if tok, ok := ipMap[m]; ok {
					return tok
				}
				tok := fmt.Sprintf("[REDACTED-IP-%d]", nextIP)
				nextIP++
				ipMap[m] = tok
				return tok
			})
			return s
		}

		if origHost != "" && origHost != "unknown-host" {
			scrubLiteral(r, origHost, "[REDACTED-HOST]")
		}
		for idx, sni := range explicitSNIs {
			sni = strings.TrimSpace(sni)
			if sni != "" {
				scrubLiteral(r, sni, fmt.Sprintf("[REDACTED-SNI-%d]", idx+1))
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

var certSubjectPattern = regexp.MustCompile(`subject=[^\s;]+`)

func redactCertSubjects(s string) string {
	return certSubjectPattern.ReplaceAllString(s, "subject=[REDACTED-CERT]")
}
