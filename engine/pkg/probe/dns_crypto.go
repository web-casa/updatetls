package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const (
	dnsCryptoTotalBudget   = 2200 * time.Millisecond
	dnsCryptoSingleTimeout = 1000 * time.Millisecond
	dnsCryptoMaxQueries    = 10
	dnsCryptoEDNSUDPSize   = 1232
	dnsCryptoMaxWireBytes  = 16384
	dnsCryptoMaxCAAWalk    = 5
)

// DNSSECAlgorithmInfo describes an observed DS or DNSKEY cryptographic algorithm.
type DNSSECAlgorithmInfo struct {
	Algorithm uint8  `json:"algorithm"`
	Name      string `json:"name"`
	Weak      bool   `json:"weak"`
}

// DNSSECObservation records DNSSEC DS/DNSKEY algorithms and the configured resolver's AD flag.
type DNSSECObservation struct {
	Status           string                `json:"status"` // "observed_ad_from_configured_resolver" | "unsigned_or_unvalidated" | "not_found" | "lookup_error"
	ADBitObserved    bool                  `json:"adBitObserved"`
	DSAlgorithms     []DNSSECAlgorithmInfo `json:"dsAlgorithms"`
	DNSKEYAlgorithms []DNSSECAlgorithmInfo `json:"dnskeyAlgorithms"`
	WeakAlgorithms   []string              `json:"weakAlgorithms"`
	Caveat           string                `json:"caveat"`
	Error            string                `json:"error,omitempty"`
}

// SVCBEndpointInfo describes a single RFC 9460 HTTPS/SVCB record without dialing advertised hints/targets.
type SVCBEndpointInfo struct {
	Mode           string   `json:"mode"` // "alias" | "service"
	Priority       uint16   `json:"priority"`
	Target         string   `json:"target"`
	ALPN           []string `json:"alpn"`
	HasECH         bool     `json:"hasEch"`
	ECHConfigBytes int      `json:"echConfigBytes,omitempty"`
	HasIPv4Hint    bool     `json:"hasIpv4Hint,omitempty"`
	HasIPv6Hint    bool     `json:"hasIpv6Hint,omitempty"`
	NoDefaultALPN  bool     `json:"noDefaultAlpn,omitempty"`
}

// HTTPSSVCBObservation records RFC 9460 HTTPS (Type 65) or SVCB (Type 64) and ECH advertisements.
type HTTPSSVCBObservation struct {
	Status       string             `json:"status"` // "present" | "not_found" | "lookup_error" | "skipped"
	QueryName    string             `json:"queryName,omitempty"`
	RecordType   string             `json:"recordType,omitempty"` // "HTTPS" | "SVCB"
	ECHPublished bool               `json:"echPublished"`
	ALPNs        []string           `json:"alpns"`
	Records      []SVCBEndpointInfo `json:"records"`
	Caveat       string             `json:"caveat"`
	Error        string             `json:"error,omitempty"`
}

// CAAObservation records RFC 8659 Certificate Authority Authorization records via bounded parent walk.
type CAAObservation struct {
	Status        string   `json:"status"` // "present" | "not_found" | "lookup_error"
	MatchedDomain string   `json:"matchedDomain,omitempty"`
	Issue         []string `json:"issue"`
	IssueWild     []string `json:"issueWild"`
	Iodef         []string `json:"iodef"`
	RecordsCount  int      `json:"recordsCount"`
	Error         string   `json:"error,omitempty"`
}

// TLSARecordInfo describes a single RFC 6698 DANE TLSA DNS record.
type TLSARecordInfo struct {
	Usage         uint8  `json:"usage"`
	UsageLabel    string `json:"usageLabel"`
	Selector      uint8  `json:"selector"`
	SelectorLabel string `json:"selectorLabel"`
	MatchingType  uint8  `json:"matchingType"`
	MatchingLabel string `json:"matchingLabel"`
	CertDataLen   int    `json:"certDataLen"`
}

// DANETLSAObservation records observed DANE TLSA records at _<port>._<proto>.<host>.
type DANETLSAObservation struct {
	Status        string           `json:"status"` // "present" | "not_found" | "lookup_error"
	QueryName     string           `json:"queryName"`
	ADBitObserved bool             `json:"adBitObserved"`
	Records       []TLSARecordInfo `json:"records"`
	Caveat        string           `json:"caveat"`
	Error         string           `json:"error,omitempty"`
}

// MTASTSObservation records an exact-host _mta-sts.<host> TXT check (never walks parents, never fetches HTTP).
type MTASTSObservation struct {
	Status    string `json:"status"` // "present" | "not_found" | "lookup_error" | "skipped"
	QueryName string `json:"queryName,omitempty"`
	Version   string `json:"version,omitempty"`
	PolicyID  string `json:"policyId,omitempty"`
	RawTXT    string `json:"rawTxt,omitempty"`
	Caveat    string `json:"caveat"`
	Error     string `json:"error,omitempty"`
}

// DNSSecurityObservation aggregates all bounded DNS cryptography & security record checks.
type DNSSecurityObservation struct {
	Status        string               `json:"status"` // "ok" | "partial" | "lookup_error" | "skipped"
	QueriesUsed   int                  `json:"queriesUsed"`
	BudgetCapped  bool                 `json:"budgetCapped,omitempty"`
	DNSSEC        DNSSECObservation    `json:"dnssec"`
	HTTPSSVCB     HTTPSSVCBObservation `json:"httpsSvcb"`
	CAA           CAAObservation       `json:"caa"`
	DANETLSA      DANETLSAObservation  `json:"daneTlsa"`
	MTASTS        MTASTSObservation    `json:"mtaSts"`
	Summary       string               `json:"summary"`
}

type dnsCryptoRunner struct {
	resolverAddr string
	budgetLeft   int
	used         int
	capped       bool
}

func resolveConfiguredDNSServer(override string) (string, error) {
	cand := strings.TrimSpace(override)
	if cand == "" {
		cand = strings.TrimSpace(os.Getenv("UPDATETLS_DNS_RESOLVER"))
	}
	if cand != "" {
		return normalizeResolverAddr(cand)
	}
	cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil || cfg == nil || len(cfg.Servers) == 0 {
		return "", errors.New("no configured recursive DNS resolver available")
	}
	port := cfg.Port
	if port == "" {
		port = "53"
	}
	for _, srv := range cfg.Servers {
		srv = strings.TrimSpace(srv)
		if srv == "" {
			continue
		}
		if addr, err := normalizeResolverAddr(net.JoinHostPort(srv, port)); err == nil {
			return addr, nil
		}
	}
	return "", errors.New("no valid IP resolver found in /etc/resolv.conf")
}

func normalizeResolverAddr(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("empty resolver address")
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		return net.JoinHostPort(addr.String(), "53"), nil
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return "", fmt.Errorf("invalid resolver address %q", raw)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "", fmt.Errorf("resolver host must be an IP address: %q", host)
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return "", fmt.Errorf("invalid resolver port %q", portStr)
	}
	return net.JoinHostPort(addr.String(), strconv.Itoa(p)), nil
}

func (r *dnsCryptoRunner) query(ctx context.Context, fqdn string, qtype uint16) (*dns.Msg, error) {
	if r.budgetLeft <= 0 {
		r.capped = true
		return nil, errors.New("DNS query cap reached")
	}
	if err := ctx.Err(); err != nil {
		r.capped = true
		return nil, err
	}
	r.budgetLeft--
	r.used++

	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(fqdn), qtype)
	msg.RecursionDesired = true
	msg.SetEdns0(dnsCryptoEDNSUDPSize, true) // DO=1, capped UDP payload 1232B

	qCtx, cancel := context.WithTimeout(ctx, dnsCryptoSingleTimeout)
	defer cancel()

	udpClient := &dns.Client{
		Net:     "udp",
		UDPSize: dnsCryptoEDNSUDPSize,
		Timeout: dnsCryptoSingleTimeout,
	}
	resp, _, err := udpClient.ExchangeContext(qCtx, msg, r.resolverAddr)
	if err == nil && resp != nil && resp.Truncated && r.budgetLeft > 0 {
		// Bounded TCP fallback on TC=1
		r.budgetLeft--
		r.used++
		tcpClient := &dns.Client{
			Net:     "tcp",
			Timeout: dnsCryptoSingleTimeout,
		}
		if tcpResp, _, tcpErr := tcpClient.ExchangeContext(qCtx, msg, r.resolverAddr); tcpErr == nil && tcpResp != nil {
			resp = tcpResp
		}
	}
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, errors.New("empty DNS response")
	}
	// Never interpret a still-truncated response as an authoritative empty answer (Codex P1-2).
	if resp.Truncated {
		return nil, errors.New("DNS response remained truncated after bounded fallback")
	}
	if resp.Len() > dnsCryptoMaxWireBytes {
		return nil, fmt.Errorf("DNS response exceeded %d-byte cap", dnsCryptoMaxWireBytes)
	}
	// Only NOERROR and NXDOMAIN are valid negative/positive answers; SERVFAIL/REFUSED/etc. are lookup errors (Codex P1-2).
	if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
		rcName := dns.RcodeToString[resp.Rcode]
		if rcName == "" {
			rcName = fmt.Sprintf("RCODE_%d", resp.Rcode)
		}
		return nil, fmt.Errorf("DNS resolver returned %s", rcName)
	}
	return resp, nil
}

func sanitizeDNSString(s string, maxLen int) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 0x20 && r <= 0x7e {
			b.WriteRune(r)
		}
		if b.Len() >= maxLen {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

func dnssecAlgInfo(alg uint8) DNSSECAlgorithmInfo {
	name, ok := dns.AlgorithmToString[alg]
	if !ok || name == "" {
		name = fmt.Sprintf("ALG_%d", alg)
	}
	weak := false
	switch alg {
	case dns.RSAMD5, dns.DSA, dns.RSASHA1, dns.DSANSEC3SHA1, dns.RSASHA1NSEC3SHA1, dns.ECCGOST:
		weak = true
	}
	return DNSSECAlgorithmInfo{
		Algorithm: alg,
		Name:      name,
		Weak:      weak,
	}
}

func tlsaUsageLabel(u uint8) string {
	switch u {
	case 0:
		return "PKIX-TA (0)"
	case 1:
		return "PKIX-EE (1)"
	case 2:
		return "DANE-TA (2)"
	case 3:
		return "DANE-EE (3)"
	default:
		return fmt.Sprintf("Usage(%d)", u)
	}
}

func tlsaSelectorLabel(s uint8) string {
	switch s {
	case 0:
		return "Cert (0)"
	case 1:
		return "SPKI (1)"
	default:
		return fmt.Sprintf("Selector(%d)", s)
	}
}

func tlsaMatchingLabel(m uint8) string {
	switch m {
	case 0:
		return "Full (0)"
	case 1:
		return "SHA-256 (1)"
	case 2:
		return "SHA-512 (2)"
	default:
		return fmt.Sprintf("Matching(%d)", m)
	}
}

func isMailProtocol(protoKind string) bool {
	switch protoKind {
	case "smtps", "smtp-starttls", "imaps", "imap-starttls", "pop3s":
		return true
	default:
		return false
	}
}

// ProbeDNSSecurity queries DNSSEC, HTTPS/SVCB+ECH, CAA (RFC 8659 bounded parent walk),
// DANE TLSA, and exact-host MTA-STS TXT using ONLY the configured recursive resolver.
func ProbeDNSSecurity(ctx context.Context, host string, port int, protoKind string, resolverOverride string) DNSSecurityObservation {
	out := DNSSecurityObservation{
		Status: "ok",
		DNSSEC: DNSSECObservation{
			Status:           "not_found",
			DSAlgorithms:     []DNSSECAlgorithmInfo{},
			DNSKEYAlgorithms: []DNSSECAlgorithmInfo{},
			WeakAlgorithms:   []string{},
			Caveat:           "AD bit reflects only the configured recursive resolver's validation flag (not local cryptographic chain-of-trust validation). Current DNSSEC signatures remain classical (RSA/ECDSA/EdDSA); post-quantum DNSSEC signing is not yet widely deployed.",
		},
		HTTPSSVCB: HTTPSSVCBObservation{
			Status:  "skipped",
			ALPNs:   []string{},
			Records: []SVCBEndpointInfo{},
			Caveat:  "RFC 9460 record inspection only; advertised SVCB targets and IP hints are never dialed.",
		},
		CAA: CAAObservation{
			Status:    "not_found",
			Issue:     []string{},
			IssueWild: []string{},
			Iodef:     []string{},
		},
		DANETLSA: DANETLSAObservation{
			Status:  "not_found",
			Records: []TLSARecordInfo{},
			Caveat:  "Observed TLSA DNS record(s) only; does not perform full DNSSEC-authenticated DANE certificate matching against the TLS peer chain.",
		},
		MTASTS: MTASTSObservation{
			Status: "skipped",
			Caveat: "Exact-host _mta-sts.<host> TXT record check only (no parent-domain guess and no external HTTPS policy fetch; mail MX hosts often differ from the organizational recipient domain).",
		},
	}

	resolverAddr, err := resolveConfiguredDNSServer(resolverOverride)
	if err != nil {
		out.Status = "lookup_error"
		out.DNSSEC.Status = "lookup_error"
		out.DNSSEC.Error = err.Error()
		out.CAA.Status = "lookup_error"
		out.CAA.Error = err.Error()
		out.DANETLSA.Status = "lookup_error"
		out.DANETLSA.Error = err.Error()
		out.Summary = fmt.Sprintf("DNS security record checks unavailable: %v", err)
		return out
	}

	dnsCtx, cancel := context.WithTimeout(ctx, dnsCryptoTotalBudget)
	defer cancel()

	runner := &dnsCryptoRunner{
		resolverAddr: resolverAddr,
		budgetLeft:   dnsCryptoMaxQueries,
	}

	var anyErr bool
	var anyOK bool

	// 1. DNSSEC (DS + DNSKEY)
	seenWeak := make(map[string]bool)
	seenDSAlg := make(map[uint8]bool)
	seenKeyAlg := make(map[uint8]bool)
	dsResp, dsErr := runner.query(dnsCtx, host, dns.TypeDS)
	keyResp, keyErr := runner.query(dnsCtx, host, dns.TypeDNSKEY)
	if dsErr != nil && keyErr != nil {
		anyErr = true
		out.DNSSEC.Status = "lookup_error"
		out.DNSSEC.Error = fmt.Sprintf("DS/DNSKEY lookup failed: %v", dsErr)
	} else {
		anyOK = true
		if dsErr == nil && dsResp != nil {
			dsCount := 0
			for _, rr := range dsResp.Answer {
				if dsRec, ok := rr.(*dns.DS); ok {
					dsCount++
					if !seenDSAlg[dsRec.Algorithm] {
						seenDSAlg[dsRec.Algorithm] = true
						info := dnssecAlgInfo(dsRec.Algorithm)
						out.DNSSEC.DSAlgorithms = append(out.DNSSEC.DSAlgorithms, info)
						if info.Weak && !seenWeak[info.Name] {
							seenWeak[info.Name] = true
							out.DNSSEC.WeakAlgorithms = append(out.DNSSEC.WeakAlgorithms, info.Name)
						}
					}
				}
			}
			// RFC 6840 §5.7: A validating resolver sets AD=1 on authenticated NODATA proofs for
			// unsigned delegations (empty DS answer). Only mark DNSSEC AD observed when DS records
			// are actually present in the authenticated response.
			if dsResp.AuthenticatedData && dsCount > 0 {
				out.DNSSEC.ADBitObserved = true
			}
		}
		if keyErr == nil && keyResp != nil {
			keyCount := 0
			for _, rr := range keyResp.Answer {
				if kRec, ok := rr.(*dns.DNSKEY); ok {
					keyCount++
					if !seenKeyAlg[kRec.Algorithm] {
						seenKeyAlg[kRec.Algorithm] = true
						info := dnssecAlgInfo(kRec.Algorithm)
						out.DNSSEC.DNSKEYAlgorithms = append(out.DNSSEC.DNSKEYAlgorithms, info)
						if info.Weak && !seenWeak[info.Name] {
							seenWeak[info.Name] = true
							out.DNSSEC.WeakAlgorithms = append(out.DNSSEC.WeakAlgorithms, info.Name)
						}
					}
				}
			}
			if keyResp.AuthenticatedData && keyCount > 0 {
				out.DNSSEC.ADBitObserved = true
			}
		}
		switch {
		case out.DNSSEC.ADBitObserved:
			out.DNSSEC.Status = "observed_ad_from_configured_resolver"
		case len(out.DNSSEC.DSAlgorithms) > 0 || len(out.DNSSEC.DNSKEYAlgorithms) > 0:
			out.DNSSEC.Status = "unsigned_or_unvalidated"
		default:
			out.DNSSEC.Status = "not_found"
		}
	}

	// 2. HTTPS / SVCB & ECH (for https, dot, doq)
	if protoKind == "https" || protoKind == "dot" || protoKind == "doq" {
		qname := host
		qtype := dns.TypeHTTPS
		rTypeLabel := "HTTPS"
		if protoKind == "https" && port != 443 {
			qname = fmt.Sprintf("_%d._https.%s", port, host)
		} else if protoKind == "dot" || protoKind == "doq" {
			qname = fmt.Sprintf("_dns.%s", host)
			qtype = dns.TypeSVCB
			rTypeLabel = "SVCB"
		}
		out.HTTPSSVCB.QueryName = qname
		out.HTTPSSVCB.RecordType = rTypeLabel

		svcbResp, svcbErr := runner.query(dnsCtx, qname, qtype)
		if svcbErr != nil {
			anyErr = true
			out.HTTPSSVCB.Status = "lookup_error"
			out.HTTPSSVCB.Error = svcbErr.Error()
		} else {
			anyOK = true
			if svcbResp.AuthenticatedData && len(svcbResp.Answer) > 0 && out.DNSSEC.Status != "lookup_error" {
				out.DNSSEC.ADBitObserved = true
				out.DNSSEC.Status = "observed_ad_from_configured_resolver"
			}
			alpnSeen := make(map[string]bool)
			extractSVCB := func(prio uint16, target string, vals []dns.SVCBKeyValue) {
				ep := SVCBEndpointInfo{
					Priority: prio,
					Target:   sanitizeDNSString(strings.TrimSuffix(target, "."), 180),
					ALPN:     []string{},
				}
				if prio == 0 {
					ep.Mode = "alias"
				} else {
					ep.Mode = "service"
					for _, kv := range vals {
						switch v := kv.(type) {
						case *dns.SVCBAlpn:
							for _, a := range v.Alpn {
								clean := sanitizeDNSString(a, 32)
								if clean != "" {
									ep.ALPN = append(ep.ALPN, clean)
									if !alpnSeen[clean] {
										alpnSeen[clean] = true
										out.HTTPSSVCB.ALPNs = append(out.HTTPSSVCB.ALPNs, clean)
									}
								}
							}
						case *dns.SVCBECHConfig:
							if len(v.ECH) > 0 {
								ep.HasECH = true
								ep.ECHConfigBytes = len(v.ECH)
								out.HTTPSSVCB.ECHPublished = true
							}
						case *dns.SVCBIPv4Hint:
							if len(v.Hint) > 0 {
								ep.HasIPv4Hint = true
							}
						case *dns.SVCBIPv6Hint:
							if len(v.Hint) > 0 {
								ep.HasIPv6Hint = true
							}
						case *dns.SVCBNoDefaultAlpn:
							ep.NoDefaultALPN = true
						}
					}
				}
				if len(out.HTTPSSVCB.Records) < 8 {
					out.HTTPSSVCB.Records = append(out.HTTPSSVCB.Records, ep)
				}
			}
			for _, rr := range svcbResp.Answer {
				switch rec := rr.(type) {
				case *dns.HTTPS:
					extractSVCB(rec.Priority, rec.Target, rec.Value)
				case *dns.SVCB:
					extractSVCB(rec.Priority, rec.Target, rec.Value)
				}
			}
			if len(out.HTTPSSVCB.Records) > 0 {
				out.HTTPSSVCB.Status = "present"
			} else {
				out.HTTPSSVCB.Status = "not_found"
			}
		}
	}

	// 3. DANE TLSA (_<port>._tcp.<host> or _<port>._udp.<host> for DoQ)
	tlsaProto := "_tcp"
	if protoKind == "doq" {
		tlsaProto = "_udp"
	}
	tlsaName := fmt.Sprintf("_%d.%s.%s", port, tlsaProto, host)
	out.DANETLSA.QueryName = tlsaName
	tlsaResp, tlsaErr := runner.query(dnsCtx, tlsaName, dns.TypeTLSA)
	if tlsaErr != nil {
		anyErr = true
		out.DANETLSA.Status = "lookup_error"
		out.DANETLSA.Error = tlsaErr.Error()
	} else {
		anyOK = true
		out.DANETLSA.ADBitObserved = tlsaResp.AuthenticatedData
		for _, rr := range tlsaResp.Answer {
			if rec, ok := rr.(*dns.TLSA); ok {
				if len(out.DANETLSA.Records) < 8 {
					out.DANETLSA.Records = append(out.DANETLSA.Records, TLSARecordInfo{
						Usage:         rec.Usage,
						UsageLabel:    tlsaUsageLabel(rec.Usage),
						Selector:      rec.Selector,
						SelectorLabel: tlsaSelectorLabel(rec.Selector),
						MatchingType:  rec.MatchingType,
						MatchingLabel: tlsaMatchingLabel(rec.MatchingType),
						CertDataLen:   len(rec.Certificate) / 2,
					})
				}
			}
		}
		if len(out.DANETLSA.Records) > 0 {
			out.DANETLSA.Status = "present"
		} else {
			out.DANETLSA.Status = "not_found"
		}
	}

	// 4. MTA-STS exact-host TXT check (mail protocols only, NO parent walk, NO HTTP fetch — Codex P1-6)
	if isMailProtocol(protoKind) {
		stsName := fmt.Sprintf("_mta-sts.%s", host)
		out.MTASTS.QueryName = stsName
		stsResp, stsErr := runner.query(dnsCtx, stsName, dns.TypeTXT)
		if stsErr != nil {
			anyErr = true
			out.MTASTS.Status = "lookup_error"
			out.MTASTS.Error = stsErr.Error()
		} else {
			anyOK = true
			found := false
			for _, rr := range stsResp.Answer {
				txt, ok := rr.(*dns.TXT)
				if !ok {
					continue
				}
				joined := sanitizeDNSString(strings.Join(txt.Txt, ""), 240)
				if strings.HasPrefix(joined, "v=STSv1") {
					found = true
					out.MTASTS.Status = "present"
					out.MTASTS.Version = "STSv1"
					out.MTASTS.RawTXT = joined
					for _, part := range strings.Split(joined, ";") {
						kv := strings.TrimSpace(part)
						if strings.HasPrefix(strings.ToLower(kv), "id=") {
							out.MTASTS.PolicyID = sanitizeDNSString(kv[3:], 64)
						}
					}
					break
				}
			}
			if !found {
				out.MTASTS.Status = "not_found"
			}
		}
	}

	// 5. CAA (RFC 8659 bounded parent walk, <= 5 levels, stopping before single-label TLD)
	curDomain := host
	caaHadErr := false
	caaWalkExhausted := false
	for depth := 0; depth < dnsCryptoMaxCAAWalk; depth++ {
		if strings.Count(curDomain, ".") < 1 {
			break // Never query a single-label TLD
		}
		caaResp, caaErr := runner.query(dnsCtx, curDomain, dns.TypeCAA)
		if caaErr != nil {
			caaHadErr = true
			out.CAA.Error = caaErr.Error()
			break
		}
		anyOK = true
		var foundAny bool
		for _, rr := range caaResp.Answer {
			rec, ok := rr.(*dns.CAA)
			if !ok {
				continue
			}
			foundAny = true
			out.CAA.RecordsCount++
			val := sanitizeDNSString(rec.Value, 128)
			switch strings.ToLower(rec.Tag) {
			case "issue":
				if len(out.CAA.Issue) < 12 {
					out.CAA.Issue = append(out.CAA.Issue, val)
				}
			case "issuewild":
				if len(out.CAA.IssueWild) < 12 {
					out.CAA.IssueWild = append(out.CAA.IssueWild, val)
				}
			case "iodef":
				if len(out.CAA.Iodef) < 6 {
					out.CAA.Iodef = append(out.CAA.Iodef, val)
				}
			}
		}
		if foundAny {
			out.CAA.Status = "present"
			out.CAA.MatchedDomain = curDomain
			break
		}
		dot := strings.IndexByte(curDomain, '.')
		if dot < 0 || dot+1 >= len(curDomain) {
			break
		}
		curDomain = curDomain[dot+1:]
		if depth == dnsCryptoMaxCAAWalk-1 && strings.Count(curDomain, ".") >= 1 {
			caaWalkExhausted = true
		}
	}
	if out.CAA.Status != "present" {
		if caaHadErr {
			anyErr = true
			out.CAA.Status = "lookup_error"
		} else if caaWalkExhausted {
			anyErr = true
			out.CAA.Status = "incomplete"
			out.CAA.Error = fmt.Sprintf("CAA parent walk stopped at %d-level safety cap before %s", dnsCryptoMaxCAAWalk, curDomain)
		}
	}

	out.QueriesUsed = runner.used
	out.BudgetCapped = runner.capped
	switch {
	case !anyOK && anyErr:
		out.Status = "lookup_error"
	case anyErr || runner.capped:
		out.Status = "partial"
	default:
		out.Status = "ok"
	}

	var parts []string
	parts = append(parts, fmt.Sprintf("DNSSEC=%s", out.DNSSEC.Status))
	if out.HTTPSSVCB.Status != "skipped" {
		if out.HTTPSSVCB.ECHPublished {
			parts = append(parts, fmt.Sprintf("%s=present(ECH)", out.HTTPSSVCB.RecordType))
		} else {
			parts = append(parts, fmt.Sprintf("%s=%s", out.HTTPSSVCB.RecordType, out.HTTPSSVCB.Status))
		}
	}
	parts = append(parts, fmt.Sprintf("CAA=%s", out.CAA.Status))
	parts = append(parts, fmt.Sprintf("TLSA=%s", out.DANETLSA.Status))
	if out.MTASTS.Status != "skipped" {
		parts = append(parts, fmt.Sprintf("MTA-STS=%s", out.MTASTS.Status))
	}
	out.Summary = fmt.Sprintf("DNS security records (%d queries): %s.", out.QueriesUsed, strings.Join(parts, ", "))
	return out
}
