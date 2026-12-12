package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	maxDNSAnswersValidate = 64 // Fail-closed cap on raw DNS answer set before validation (Codex P1-2)
	maxDNSAnswersDisplay  = 16 // Display cap applied ONLY AFTER validating all returned IPs
)

type protocolPortSpec struct {
	DefaultPort  int
	AllowedPorts map[int]bool
}

var (
	domainRegex  = regexp.MustCompile(`^(?i)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
	allowedPorts = map[int]string{
		443:  "https",
		8443: "https",
		853:  "dot",
		465:  "smtps",
		587:  "smtp-starttls",
		993:  "imaps",
		143:  "imap-starttls",
		995:  "pop3s",
	}

	protocolSpecs = map[string]protocolPortSpec{
		"https":         {DefaultPort: 443, AllowedPorts: map[int]bool{443: true, 8443: true}},
		"dot":           {DefaultPort: 853, AllowedPorts: map[int]bool{853: true}},
		"doq":           {DefaultPort: 853, AllowedPorts: map[int]bool{853: true}},
		"smtps":         {DefaultPort: 465, AllowedPorts: map[int]bool{465: true}},
		"smtp-starttls": {DefaultPort: 587, AllowedPorts: map[int]bool{587: true}},
		"imaps":         {DefaultPort: 993, AllowedPorts: map[int]bool{993: true}},
		"imap-starttls": {DefaultPort: 143, AllowedPorts: map[int]bool{143: true}},
		"pop3s":         {DefaultPort: 995, AllowedPorts: map[int]bool{995: true}},
	}

	blockedPrefixes = mustParsePrefixes([]string{
		// IPv4 special-purpose ranges (IANA RFC 6890)
		"0.0.0.0/8",          // This network
		"10.0.0.0/8",         // RFC 1918 private
		"100.64.0.0/10",      // Shared / CGNAT (RFC 6598)
		"127.0.0.0/8",        // Loopback
		"169.254.0.0/16",     // Link-local & cloud metadata (169.254.169.254)
		"172.16.0.0/12",      // RFC 1918 private
		"192.0.0.0/24",       // IETF protocol assignments
		"192.0.2.0/24",       // TEST-NET-1
		"192.88.99.0/24",     // Deprecated 6to4 relay
		"192.168.0.0/16",     // RFC 1918 private
		"198.18.0.0/15",      // Benchmarking
		"198.51.100.0/24",    // TEST-NET-2
		"203.0.113.0/24",     // TEST-NET-3
		"224.0.0.0/4",        // Multicast
		"240.0.0.0/4",        // Reserved
		"255.255.255.255/32", // Broadcast

		// IPv6 special-purpose ranges
		"::/128",        // Unspecified
		"::1/128",       // Loopback
		"64:ff9b::/96",  // NAT64 well-known
		"64:ff9b:1::/48",
		"100::/64",      // Discard-only
		"2001::/32",     // Teredo
		"2001:2::/48",   // Benchmarking
		"2001:20::/28",  // ORCHIDv2 (RFC 7343)
		"2001:db8::/32", // Documentation
		"2002::/16",     // 6to4 (can embed private/metadata IPv4)
		"3fff::/20",     // Documentation (RFC 9637)
		"fc00::/7",      // Unique local
		"fe80::/10",     // Link-local
		"fec0::/10",     // Site-local deprecated
		"ff00::/8",      // Multicast
	})

	ipv6GlobalUnicast = netip.MustParsePrefix("2000::/3")
)

func mustParsePrefixes(list []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// IsPublicRoutable returns true only for globally routable public IPv4/IPv6 addresses.
// IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1) are unmapped and validated as IPv4; scoped zones are rejected.
func IsPublicRoutable(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()

	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() {
		return false
	}

	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return false
		}
	}

	if addr.Is6() && !ipv6GlobalUnicast.Contains(addr) {
		return false
	}

	return true
}

// SanitizePublicTarget validates hostname + allowed standard TLS port and returns normalized host, port, and protocol kind.
// Preserved for backwards compatibility; delegates to SanitizePublicTargetWithProtocol(raw, "").
func SanitizePublicTarget(raw string) (host string, port int, protoKind string, err error) {
	return SanitizePublicTargetWithProtocol(raw, "")
}

// SanitizePublicTargetWithProtocol validates hostname, optional explicit protocol, and strict port allowlist.
// Unknown protocols or protocol/port mismatches fail closed.
func SanitizePublicTargetWithProtocol(raw, rawProto string) (host string, port int, protoKind string, err error) {
	cleaned := strings.TrimSpace(strings.ToLower(raw))
	cleaned = strings.TrimPrefix(cleaned, "https://")
	cleaned = strings.TrimPrefix(cleaned, "http://")
	if idx := strings.IndexAny(cleaned, "/?#"); idx >= 0 {
		cleaned = cleaned[:idx]
	}
	cleaned = strings.TrimSuffix(cleaned, ".")

	explicitProto := strings.TrimSpace(strings.ToLower(rawProto))
	var spec protocolPortSpec
	if explicitProto != "" {
		var ok bool
		spec, ok = protocolSpecs[explicitProto]
		if !ok {
			return "", 0, "", errors.New("unsupported protocol for public probe (allowed: https, dot, doq, smtps, smtp-starttls, imaps, imap-starttls, pop3s)")
		}
	}

	hasPort := false
	port = 443
	if explicitProto != "" {
		port = spec.DefaultPort
	}
	host = cleaned
	if strings.Contains(cleaned, ":") {
		h, pStr, splitErr := net.SplitHostPort(cleaned)
		if splitErr != nil {
			return "", 0, "", errors.New("invalid host:port format")
		}
		p, convErr := strconv.Atoi(pStr)
		if convErr != nil {
			return "", 0, "", errors.New("invalid port number")
		}
		host = strings.TrimSuffix(h, ".")
		port = p
		hasPort = true
	}

	if explicitProto != "" {
		if !spec.AllowedPorts[port] {
			return "", 0, "", fmt.Errorf("port %d is not permitted for protocol %q", port, explicitProto)
		}
		protoKind = explicitProto
	} else {
		kind, ok := allowedPorts[port]
		if !ok {
			return "", 0, "", errors.New("port not allowed for public probe (allowed: 443, 8443, 853, 465, 587, 993, 143, 995)")
		}
		protoKind = kind
		_ = hasPort
	}

	if len(host) == 0 || len(host) > 253 {
		return "", 0, "", errors.New("invalid domain name length")
	}
	if _, ipErr := netip.ParseAddr(host); ipErr == nil {
		return "", 0, "", errors.New("raw IP addresses are not permitted; provide a public domain name")
	}
	if !domainRegex.MatchString(host) {
		return "", 0, "", errors.New("invalid domain name syntax")
	}
	for _, blockedSuffix := range []string{".local", ".internal", ".localhost", ".lan", ".home", ".arpa"} {
		if strings.HasSuffix(host, blockedSuffix) {
			return "", 0, "", errors.New("internal or reserved domain suffix is not permitted")
		}
	}

	return host, port, protoKind, nil
}

// ValidateAndPartitionPublicIPs validates EVERY resolved address BEFORE truncation or selection (Codex P1-2).
// Rejects oversized answer sets (>64) and fails closed if any single resolved address is non-public or scoped.
func ValidateAndPartitionPublicIPs(ips []netip.Addr) (primary netip.Addr, secondary *netip.Addr, v4Count, v6Count int, allResolved []string, err error) {
	if len(ips) == 0 {
		return netip.Addr{}, nil, 0, 0, nil, errors.New("no DNS records found")
	}
	if len(ips) > maxDNSAnswersValidate {
		return netip.Addr{}, nil, 0, 0, nil, fmt.Errorf("DNS answer set too large (%d > %d max allowed)", len(ips), maxDNSAnswersValidate)
	}

	var publicV4 []netip.Addr
	var publicV6 []netip.Addr
	seen := make(map[string]bool, len(ips))

	// Validate ALL returned addresses before slicing display list (Codex P1-2).
	for _, rawAddr := range ips {
		if rawAddr.Zone() != "" {
			return netip.Addr{}, nil, 0, 0, nil, errors.New("target resolved to a scoped IP address (blocked by SSRF guard)")
		}
		addr := rawAddr.Unmap()
		if !IsPublicRoutable(addr) {
			return netip.Addr{}, nil, 0, 0, nil, errors.New("target resolved to a non-public or reserved IP address (blocked by SSRF guard)")
		}
		s := addr.String()
		if seen[s] {
			continue
		}
		seen[s] = true
		if len(allResolved) < maxDNSAnswersDisplay {
			allResolved = append(allResolved, s)
		}
		if addr.Is4() {
			publicV4 = append(publicV4, addr)
		} else {
			publicV6 = append(publicV6, addr)
		}
	}

	v4Count = len(publicV4)
	v6Count = len(publicV6)
	if v4Count > 0 {
		primary = publicV4[0]
		if v6Count > 0 {
			sec := publicV6[0]
			secondary = &sec
		}
		return primary, secondary, v4Count, v6Count, allResolved, nil
	}
	if v6Count > 0 {
		return publicV6[0], nil, v4Count, v6Count, allResolved, nil
	}
	return netip.Addr{}, nil, 0, 0, nil, errors.New("no globally routable public IP available")
}

// ResolveAndPinDualStack performs a single bounded target-address resolution snapshot and returns
// verified primary + optional secondary (opposite address family) public IPs.
func ResolveAndPinDualStack(ctx context.Context, host string) (primary netip.Addr, secondary *netip.Addr, v4Count, v6Count int, allResolved []string, err error) {
	dnsCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()

	resolver := &net.Resolver{PreferGo: true}
	// Trailing dot enforces absolute FQDN lookup, bypassing /etc/resolv.conf search domains & ndots expansion.
	fqdn := host
	if !strings.HasSuffix(fqdn, ".") {
		fqdn += "."
	}
	ips, lookupErr := resolver.LookupNetIP(dnsCtx, "ip", fqdn)
	if lookupErr != nil {
		return netip.Addr{}, nil, 0, 0, nil, fmt.Errorf("DNS resolution failed for %s", host)
	}
	if len(ips) == 0 {
		return netip.Addr{}, nil, 0, 0, nil, fmt.Errorf("no DNS records found for %s", host)
	}
	return ValidateAndPartitionPublicIPs(ips)
}

// ResolveAndPin performs a single bounded DNS lookup and returns verified public IPs.
// Preserved for backwards compatibility; delegates to ResolveAndPinDualStack.
func ResolveAndPin(ctx context.Context, host string) (selected netip.Addr, allResolved []string, err error) {
	primary, _, _, _, all, err := ResolveAndPinDualStack(ctx, host)
	return primary, all, err
}
