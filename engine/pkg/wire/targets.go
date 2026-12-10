package wire

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

const (
	MaxProbeTargets = 32
)

// ErrInvalidTargetSpec is wrapped on all CLI target specification/usage errors so callers can map exit code 2 cleanly.
var ErrInvalidTargetSpec = errors.New("invalid target specification")

// TargetSpec represents a validated, normalized active-probe target for offline/local host auditing.
type TargetSpec struct {
	Raw              string `json:"raw"`
	Scheme           string `json:"scheme"`     // "https" | "tls" | "rediss" | "ssh" | "postgres" | "mysql" | "smtp" | "imap" | "tlcp" | "gm-tls13"
	Host             string `json:"host"`       // literal IP or hostname
	Port             int    `json:"port"`       // 1..65535
	Addr             string `json:"addr"`       // net.JoinHostPort(Host, Port)
	SNI              string `json:"sni"`        // optional explicit SNI; never auto-set to "localhost" for IPs
	PGMode           string `json:"pgMode"`     // for postgres: "sslrequest" | "direct" | "auto"
	GMMode           string `json:"gmMode"`     // for gm-tls13: "rfc8998" | "sm2-pqc"
	VerifyMode       string `json:"verifyMode"` // "diagnostic" | "strict"
	IsLoopback       bool   `json:"isLoopback"`
	AllowNonLoopback bool   `json:"-"`
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(strings.ToLower(host))
	if h == "localhost" {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Unmap().IsLoopback()
	}
	return false
}

// ParseTargets validates repeatable --target specs with strict URL parameter parsing,
// loopback boundary checks, and backward-compatible single bare host:port + --sni support.
func ParseTargets(rawTargets []string, legacySNI string, allowNonLoopback bool) ([]TargetSpec, error) {
	if len(rawTargets) > MaxProbeTargets {
		return nil, fmt.Errorf("%w: too many --target values (%d > max %d)", ErrInvalidTargetSpec, len(rawTargets), MaxProbeTargets)
	}
	trimmedLegacySNI := strings.TrimSpace(legacySNI)
	if trimmedLegacySNI != "" && len(rawTargets) > 1 {
		return nil, fmt.Errorf("%w: ambiguous --sni flag with multiple --target arguments; attach ?sni=<hostname> to each target URL instead", ErrInvalidTargetSpec)
	}

	out := make([]TargetSpec, 0, len(rawTargets))
	for _, raw := range rawTargets {
		spec, err := parseOneTarget(raw, trimmedLegacySNI, allowNonLoopback)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid --target %q: %v", ErrInvalidTargetSpec, raw, err)
		}
		out = append(out, spec)
	}
	return out, nil
}

func parseOneTarget(raw string, legacySNI string, allowNonLoopback bool) (TargetSpec, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return TargetSpec{}, errors.New("empty target")
	}

	// Backward compatibility: bare host:port or [::1]:443 without scheme
	if !strings.Contains(cleaned, "://") {
		h, pStr, err := net.SplitHostPort(cleaned)
		if err != nil {
			return TargetSpec{}, fmt.Errorf("expected scheme://host:port or host:port (%v)", err)
		}
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 1 || p > 65535 {
			return TargetSpec{}, errors.New("port must be between 1 and 65535")
		}
		loopback := isLoopbackHost(h)
		if !loopback && !allowNonLoopback {
			return TargetSpec{}, fmt.Errorf("non-loopback target %q blocked by default; pass --allow-non-loopback to opt in", h)
		}
		return TargetSpec{
			Raw:              cleaned,
			Scheme:           "https",
			Host:             h,
			Port:             p,
			Addr:             net.JoinHostPort(h, strconv.Itoa(p)),
			SNI:              legacySNI,
			VerifyMode:       "diagnostic",
			IsLoopback:       loopback,
			AllowNonLoopback: allowNonLoopback,
		}, nil
	}

	u, err := url.Parse(cleaned)
	if err != nil {
		return TargetSpec{}, fmt.Errorf("malformed URL: %w", err)
	}
	if u.User != nil {
		return TargetSpec{}, errors.New("credentials in target URL are not permitted")
	}
	if u.Path != "" && u.Path != "/" {
		return TargetSpec{}, fmt.Errorf("unexpected path %q in target URL", u.Path)
	}
	if u.Fragment != "" {
		return TargetSpec{}, errors.New("URL fragments are not permitted")
	}

	scheme := strings.ToLower(u.Scheme)
	var defaultPort int
	switch scheme {
	case "https", "tls":
		defaultPort = 443
	case "rediss":
		defaultPort = 6379
	case "ssh":
		defaultPort = 22
	case "postgres", "postgresql":
		scheme = "postgres"
		defaultPort = 5432
	case "mysql", "mariadb":
		scheme = "mysql"
		defaultPort = 3306
	case "smtp":
		defaultPort = 587
	case "imap":
		defaultPort = 143
	case "tlcp", "gm-tls13":
		defaultPort = 443
	default:
		return TargetSpec{}, fmt.Errorf("unsupported scheme %q (supported: https, tls, rediss, ssh, postgres, mysql, smtp, imap, tlcp, gm-tls13)", scheme)
	}

	host := u.Hostname()
	if host == "" {
		return TargetSpec{}, errors.New("missing host in target URL")
	}
	port := defaultPort
	if portStr := u.Port(); portStr != "" {
		p, pErr := strconv.Atoi(portStr)
		if pErr != nil || p < 1 || p > 65535 {
			return TargetSpec{}, errors.New("port must be between 1 and 65535")
		}
		port = p
	}

	// Validate query parameters strictly (reject duplicates and unknown keys)
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return TargetSpec{}, fmt.Errorf("invalid query string: %w", err)
	}

	spec := TargetSpec{
		Raw:              cleaned,
		Scheme:           scheme,
		Host:             host,
		Port:             port,
		Addr:             net.JoinHostPort(host, strconv.Itoa(port)),
		PGMode:           "sslrequest",
		GMMode:           "rfc8998",
		VerifyMode:       "diagnostic",
		IsLoopback:       isLoopbackHost(host),
		AllowNonLoopback: allowNonLoopback,
	}

	for key, vals := range q {
		if len(vals) != 1 {
			return TargetSpec{}, fmt.Errorf("duplicate or empty query parameter %q", key)
		}
		val := strings.TrimSpace(vals[0])
		switch key {
		case "sni":
			if scheme == "ssh" {
				return TargetSpec{}, errors.New("parameter sni is not valid for ssh targets")
			}
			if val == "" || len(val) > 253 {
				return TargetSpec{}, errors.New("invalid sni value")
			}
			if legacySNI != "" {
				return TargetSpec{}, errors.New("cannot specify both --sni and ?sni= query parameter")
			}
			spec.SNI = val
		case "mode", "tls":
			if scheme == "postgres" {
				m := strings.ToLower(val)
				if m != "sslrequest" && m != "direct" && m != "auto" {
					return TargetSpec{}, fmt.Errorf("invalid postgres mode %q (allowed: sslrequest, direct, auto)", val)
				}
				spec.PGMode = m
			} else if scheme == "gm-tls13" && key == "mode" {
				m := strings.ToLower(val)
				if m != "rfc8998" && m != "sm2-pqc" {
					return TargetSpec{}, fmt.Errorf("invalid gm-tls13 mode %q (allowed: rfc8998, sm2-pqc)", val)
				}
				spec.GMMode = m
			} else {
				return TargetSpec{}, fmt.Errorf("parameter %q is not valid for %s targets", key, scheme)
			}
		case "verify":
			if scheme == "ssh" {
				return TargetSpec{}, errors.New("parameter verify is not valid for ssh targets")
			}
			v := strings.ToLower(val)
			if v != "diagnostic" && v != "strict" {
				return TargetSpec{}, fmt.Errorf("invalid verify mode %q (allowed: diagnostic, strict)", val)
			}
			spec.VerifyMode = v
		default:
			return TargetSpec{}, fmt.Errorf("unknown query parameter %q", key)
		}
	}

	if spec.SNI == "" && legacySNI != "" && scheme != "ssh" {
		spec.SNI = legacySNI
	}

	if !spec.IsLoopback && !allowNonLoopback {
		return TargetSpec{}, fmt.Errorf("non-loopback target %q blocked by default; pass --allow-non-loopback to opt in", host)
	}

	return spec, nil
}
