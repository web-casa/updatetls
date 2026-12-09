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

var (
	domainRegex  = regexp.MustCompile(`^(?i)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
	allowedPorts = map[int]string{
		443:  "https",
		8443: "https",
		853:  "dot",
		465:  "smtps",
		993:  "imaps",
		995:  "pop3s",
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
// IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1) are unmapped and validated as IPv4.
func IsPublicRoutable(addr netip.Addr) bool {
	if !addr.IsValid() {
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
func SanitizePublicTarget(raw string) (host string, port int, protoKind string, err error) {
	cleaned := strings.TrimSpace(strings.ToLower(raw))
	cleaned = strings.TrimPrefix(cleaned, "https://")
	cleaned = strings.TrimPrefix(cleaned, "http://")
	if idx := strings.IndexAny(cleaned, "/?#"); idx >= 0 {
		cleaned = cleaned[:idx]
	}
	cleaned = strings.TrimSuffix(cleaned, ".")

	port = 443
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
	}

	kind, ok := allowedPorts[port]
	if !ok {
		return "", 0, "", errors.New("port not allowed for public probe (allowed: 443, 8443, 853, 465, 993, 995)")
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
	// Reject obvious internal TLDs
	for _, blockedSuffix := range []string{".local", ".internal", ".localhost", ".lan", ".home", ".arpa"} {
		if strings.HasSuffix(host, blockedSuffix) {
			return "", 0, "", errors.New("internal or reserved domain suffix is not permitted")
		}
	}

	return host, port, kind, nil
}

// ResolveAndPin performs a single bounded DNS lookup and returns verified public IPs.
// If any resolved record is non-public (potential DNS rebinding or split-horizon internal target), the lookup fails closed.
func ResolveAndPin(ctx context.Context, host string) (selected netip.Addr, allResolved []string, err error) {
	dnsCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	resolver := &net.Resolver{PreferGo: true}
	ips, lookupErr := resolver.LookupNetIP(dnsCtx, "ip", host)
	if lookupErr != nil {
		return netip.Addr{}, nil, fmt.Errorf("DNS resolution failed for %s", host)
	}
	if len(ips) == 0 {
		return netip.Addr{}, nil, fmt.Errorf("no DNS records found for %s", host)
	}
	if len(ips) > 16 {
		ips = ips[:16]
	}

	var publicV4 []netip.Addr
	var publicV6 []netip.Addr
	for _, rawAddr := range ips {
		addr := rawAddr.Unmap()
		if !IsPublicRoutable(addr) {
			return netip.Addr{}, nil, errors.New("target resolved to a non-public or reserved IP address (blocked by SSRF guard)")
		}
		allResolved = append(allResolved, addr.String())
		if addr.Is4() {
			publicV4 = append(publicV4, addr)
		} else {
			publicV6 = append(publicV6, addr)
		}
	}

	if len(publicV4) > 0 {
		return publicV4[0], allResolved, nil
	}
	if len(publicV6) > 0 {
		return publicV6[0], allResolved, nil
	}
	return netip.Addr{}, nil, errors.New("no globally routable public IP available")
}
