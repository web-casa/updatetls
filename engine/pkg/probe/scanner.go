package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strings"
	"time"
)

const ScanSchemaVersion = "updatetls.scan.v1"

type CertAnalysis struct {
	Depth                 int    `json:"depth"`
	Role                  string `json:"role"` // "leaf" | "intermediate_ca" | "root_ca" | "non_ca_extra"
	Subject               string `json:"subject"`
	Issuer                string `json:"issuer"`
	IsCA                  bool   `json:"isCA"`
	PublicKeyAlgorithm    string `json:"publicKeyAlgorithm"`
	KeyDetail             string `json:"keyDetail"`
	SignatureAlgorithm    string `json:"signatureAlgorithm"`
	NotBefore             string `json:"notBefore"`
	NotAfter              string `json:"notAfter"`
	IsLeafP256            bool   `json:"isLeafP256"`
	IsAffectedP256CAKey   bool   `json:"isAffectedP256CAKey"`
}

type Chrome2027Assessment struct {
	Status       string         `json:"status"` // "observed_p256_ca" | "not_observed_in_served_chain" | "unknown"
	StatusLabel  string         `json:"statusLabel"`
	Summary      string         `json:"summary"`
	Caveat       string         `json:"caveat"`
	AffectedCAs  []string       `json:"affectedCAs"`
	LeafIsP256   bool           `json:"leafIsP256"`
	ServedChain  []CertAnalysis `json:"servedChain"`
}

type ScanObservation struct {
	Schema        string `json:"schema"`
	ProbeEngine   string `json:"probeEngine"`
	ClientProfile string `json:"clientProfile"`
	ScannedAt     string `json:"scannedAt"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	ProtocolKind  string `json:"protocolKind"`
	PinnedIP      string `json:"pinnedIp"`
	AllResolvedIP []string `json:"allResolvedIps"`

	TLS struct {
		Version             string `json:"version"`
		CipherSuite         string `json:"cipherSuite"`
		NegotiatedGroup     string `json:"negotiatedGroup"`
		IsHybridMLKEM       bool   `json:"isHybridMlKem"`
		ALPN                string `json:"alpn"`
		ChainVerifiedSystem bool   `json:"chainVerifiedSystem"`
		VerifyError         string `json:"verifyError,omitempty"`
		HandshakeMs         int64  `json:"handshakeMs"`
		ClassicalHandshakeMs int64 `json:"classicalHandshakeMs,omitempty"`
		GroupsOffered       []string `json:"groupsOffered"`
	} `json:"tls"`

	HandshakeWire struct {
		PQC       HandshakeTapMetrics  `json:"pqc"`
		Classical *HandshakeTapMetrics `json:"classical,omitempty"`
		ClientHelloDeltaBytes *int     `json:"clientHelloDeltaBytes,omitempty"`
		MTURiskLevel string            `json:"mtuRiskLevel"` // "low" | "watch" | "elevated" | "unknown"
		Observation  string            `json:"observation"`
	} `json:"handshakeWire"`

	EdgeVsOrigin struct {
		HTTPProbeStatus         string   `json:"httpProbeStatus"` // "ok" | "failed" | "skipped"
		HTTPProbeError          string   `json:"httpProbeError,omitempty"`
		CDNDetected             string   `json:"cdnDetected,omitempty"`
		ServerHeader            string   `json:"serverHeader,omitempty"`
		EdgeSignals             []string `json:"edgeSignals"`
		HSTS                    string   `json:"hsts"`            // "enabled" | "not_set" | "unknown"
		HTTP3Advertised         string   `json:"http3Advertised"` // "advertised" | "not_detected" | "unknown"
		OriginVisibilityWarning bool     `json:"originVisibilityWarning"`
		Summary                 string   `json:"summary"`
	} `json:"edgeVsOrigin"`

	Chrome2027 Chrome2027Assessment `json:"chrome2027"`

	Limitations []string `json:"limitations"`
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS10:
		return "TLSv1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func curveName(c tls.CurveID) (name string, isHybridPQC bool) {
	switch c {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768", true
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768", true
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024", true
	case tls.X25519:
		return "X25519", false
	case tls.CurveP256:
		return "secp256r1 (P-256)", false
	case tls.CurveP384:
		return "secp384r1 (P-384)", false
	case tls.CurveP521:
		return "secp521r1 (P-521)", false
	case 0:
		return "None / RSA Key Exchange", false
	default:
		return fmt.Sprintf("CurveID(0x%04x)", uint16(c)), false
	}
}

// AnalyzeDERChain inspects actual X.509 DER certificates for Chrome's planned March 15, 2027 P-256 CA distrust rule.
func AnalyzeDERChain(certs []*x509.Certificate) Chrome2027Assessment {
	out := Chrome2027Assessment{
		Status:      "unknown",
		StatusLabel: "Unable to Determine",
		AffectedCAs: []string{},
		ServedChain: make([]CertAnalysis, 0, len(certs)),
		Caveat:      "This check inspects only the certificates sent by the server during this single handshake. Servers normally omit root anchors, and Chrome may construct an alternate trust path via cross-signatures or Chrome Root Store.",
	}

	if len(certs) == 0 {
		out.Summary = "No peer certificates were observed during the handshake."
		return out
	}

	for i, cert := range certs {
		pkAlg := cert.PublicKeyAlgorithm.String()
		keyDetail := pkAlg
		isP256Key := false

		switch pk := cert.PublicKey.(type) {
		case *ecdsa.PublicKey:
			curveStr := pk.Curve.Params().Name
			keyDetail = fmt.Sprintf("ECDSA %s", curveStr)
			if strings.EqualFold(curveStr, "P-256") || strings.EqualFold(curveStr, "prime256v1") || strings.EqualFold(curveStr, "secp256r1") {
				isP256Key = true
			}
		case *rsa.PublicKey:
			keyDetail = fmt.Sprintf("RSA %d-bit", pk.N.BitLen())
		case ed25519.PublicKey:
			keyDetail = "Ed25519"
		default:
			keyDetail = pkAlg
		}

		role := "non_ca_extra"
		if i == 0 {
			role = "leaf"
		} else if cert.IsCA {
			if cert.Subject.String() == cert.Issuer.String() {
				role = "root_ca"
			} else {
				role = "intermediate_ca"
			}
		}

		isLeafP256 := i == 0 && isP256Key
		// Chrome's March 15, 2027 distrust specifically targets CA keys (IsCA == true), not leaf keys.
		isAffectedCA := i >= 1 && cert.IsCA && isP256Key

		if isLeafP256 {
			out.LeafIsP256 = true
		}
		if isAffectedCA {
			out.AffectedCAs = append(out.AffectedCAs, cert.Subject.String())
		}

		out.ServedChain = append(out.ServedChain, CertAnalysis{
			Depth:               i,
			Role:                role,
			Subject:             cert.Subject.String(),
			Issuer:              cert.Issuer.String(),
			IsCA:                cert.IsCA,
			PublicKeyAlgorithm:  pkAlg,
			KeyDetail:           keyDetail,
			SignatureAlgorithm:  cert.SignatureAlgorithm.String(),
			NotBefore:           cert.NotBefore.UTC().Format(time.RFC3339),
			NotAfter:            cert.NotAfter.UTC().Format(time.RFC3339),
			IsLeafP256:          isLeafP256,
			IsAffectedP256CAKey: isAffectedCA,
		})
	}

	if len(out.AffectedCAs) > 0 {
		out.Status = "observed_p256_ca"
		out.StatusLabel = "P-256 CA Key Observed in Served Chain"
		out.Summary = fmt.Sprintf("Observed %d CA certificate(s) using ECDSA P-256 (%s). Chrome plans to stop trusting ECDSA P-256 CA keys starting March 15, 2027. If you use managed CDN certificates (e.g. Cloudflare Universal SSL), verify your provider’s automated chain rotation plan and re-test before the deadline.", len(out.AffectedCAs), strings.Join(out.AffectedCAs, "; "))
	} else {
		out.Status = "not_observed_in_served_chain"
		out.StatusLabel = "Not Observed in Served Chain (Verify Trust Anchor)"
		out.Summary = "No ECDSA P-256 CA key was observed among the certificates sent in this handshake. Because servers omit root CAs and browsers may follow alternate cross-signed paths, confirm your full Chrome trust path directly."
	}

	return out
}

func dialPinnedTLS(ctx context.Context, pinnedIP netip.Addr, host string, port int, protoKind string, curves []tls.CurveID) (tls.ConnectionState, HandshakeTapMetrics, int64, bool, string, error) {
	addr := net.JoinHostPort(pinnedIP.String(), fmt.Sprintf("%d", port))
	dialer := &net.Dialer{Timeout: 4 * time.Second}

	start := time.Now()
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, HandshakeTapMetrics{}, 0, false, "", fmt.Errorf("TCP connect to pinned IP %s failed", addr)
	}
	defer rawConn.Close()

	_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))
	tap := newTLSTapConn(rawConn)

	alpn := []string{}
	if protoKind == "https" {
		alpn = []string{"h2", "http/1.1"}
	}

	// Perform handshake with InsecureSkipVerify=true so we can always capture the real negotiated group & DER chain,
	// then run explicit x509.Verify with DNSName=host against the system root pool to report honest verification status.
	tlsCfg := &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
		CurvePreferences:   curves,
		NextProtos:         alpn,
		InsecureSkipVerify: true,
	}

	tlsConn := tls.Client(tap, tlsCfg)
	if hsErr := tlsConn.HandshakeContext(ctx); hsErr != nil {
		metrics := tap.StopCapture()
		return tls.ConnectionState{}, metrics, time.Since(start).Milliseconds(), false, "", fmt.Errorf("TLS handshake failed: %v", hsErr)
	}

	durationMs := time.Since(start).Milliseconds()
	state := tlsConn.ConnectionState()
	metrics := tap.StopCapture()

	// Explicit standard X.509 verification against host + system roots
	verified := false
	verifyErrMsg := ""
	if len(state.PeerCertificates) > 0 {
		intermediates := x509.NewCertPool()
		for _, ic := range state.PeerCertificates[1:] {
			intermediates.AddCert(ic)
		}
		_, vErr := state.PeerCertificates[0].Verify(x509.VerifyOptions{
			DNSName:       host,
			Intermediates: intermediates,
			CurrentTime:   time.Now(),
		})
		if vErr == nil {
			verified = true
		} else {
			verifyErrMsg = vErr.Error()
		}
	}

	return state, metrics, durationMs, verified, verifyErrMsg, nil
}

func probePinnedHTTPHeaders(ctx context.Context, pinnedIP netip.Addr, host string, port int) (ok bool, errMsg string, cdn string, serverHeader string, signals []string, hsts bool, h3 bool) {
	signals = []string{}
	addr := net.JoinHostPort(pinnedIP.String(), fmt.Sprintf("%d", port))

	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
			d := &net.Dialer{Timeout: 3 * time.Second}
			return d.DialContext(dctx, "tcp", addr)
		},
		TLSClientConfig: &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   4 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	targetURL := fmt.Sprintf("https://%s/", host)
	if port != 443 {
		targetURL = fmt.Sprintf("https://%s:%d/", host, port)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, targetURL, nil)
	if err != nil {
		return false, err.Error(), "", "", signals, false, false
	}
	req.Host = host
	req.Header.Set("User-Agent", "UpdateTLS-GoProbe/1.0 (+https://updatetls.dev)")

	resp, err := client.Do(req)
	if err != nil {
		return false, err.Error(), "", "", signals, false, false
	}
	defer resp.Body.Close()

	serverHeader = resp.Header.Get("Server")
	cfRay := resp.Header.Get("CF-Ray")
	amzCf := resp.Header.Get("X-Amz-Cf-Id")
	fastly := resp.Header.Get("X-Served-By")
	vercel := resp.Header.Get("X-Vercel-Id")
	akamai := resp.Header.Get("X-Akamai-Transformed")
	via := resp.Header.Get("Via")
	altSvc := resp.Header.Get("Alt-Svc")
	hsts = resp.Header.Get("Strict-Transport-Security") != ""
	h3 = strings.Contains(altSvc, "h3=") || strings.Contains(altSvc, "h3-29=")

	lowerSrv := strings.ToLower(serverHeader)
	switch {
	case cfRay != "" || strings.Contains(lowerSrv, "cloudflare"):
		cdn = "Cloudflare Edge"
		if cfRay != "" {
			signals = append(signals, "cf-ray: "+cfRay)
		}
	case amzCf != "" || strings.Contains(strings.ToLower(via), "cloudfront"):
		cdn = "AWS CloudFront"
		signals = append(signals, "x-amz-cf-id present")
	case strings.Contains(strings.ToLower(fastly), "cache-") || strings.Contains(lowerSrv, "fastly"):
		cdn = "Fastly CDN"
		if fastly != "" {
			signals = append(signals, "x-served-by: "+fastly)
		}
	case vercel != "" || strings.Contains(lowerSrv, "vercel"):
		cdn = "Vercel Edge Network"
		if vercel != "" {
			signals = append(signals, "x-vercel-id present")
		}
	case akamai != "":
		cdn = "Akamai Edge"
		signals = append(signals, "akamai header present")
	case lowerSrv == "gws" || lowerSrv == "sffe" || lowerSrv == "esf":
		cdn = "Google Front End (GFE)"
	}

	if serverHeader != "" {
		signals = append(signals, "server: "+serverHeader)
	}
	if h3 {
		signals = append(signals, "alt-svc: HTTP/3 (h3)")
	}
	return true, "", cdn, serverHeader, signals, hsts, h3
}

// ScanPublicHost executes a single-resolution pinned-IP TLS 1.3 PQC + classical baseline observation.
func ScanPublicHost(ctx context.Context, rawHost string) (*ScanObservation, error) {
	host, port, protoKind, err := SanitizePublicTarget(rawHost)
	if err != nil {
		return nil, err
	}

	pinnedIP, allResolved, err := ResolveAndPin(ctx, host)
	if err != nil {
		return nil, err
	}

	pqcCurves := []tls.CurveID{
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.SecP384r1MLKEM1024,
		tls.X25519,
		tls.CurveP256,
	}
	classicalCurves := []tls.CurveID{
		tls.X25519,
		tls.CurveP256,
	}

	pqcState, pqcWire, pqcMs, verified, verifyErr, err := dialPinnedTLS(ctx, pinnedIP, host, port, protoKind, pqcCurves)
	if err != nil {
		return nil, err
	}

	offeredNames := make([]string, 0, len(pqcCurves))
	for _, c := range pqcCurves {
		name, _ := curveName(c)
		offeredNames = append(offeredNames, name)
	}

	obs := &ScanObservation{
		Schema:        ScanSchemaVersion,
		ProbeEngine:   fmt.Sprintf("UpdateTLS Unified Engine (%s)", runtime.Version()),
		ClientProfile: fmt.Sprintf("TLS 1.3 Hybrid PQC (%s)", strings.Join(offeredNames, ", ")),
		ScannedAt:     time.Now().UTC().Format(time.RFC3339),
		Host:          host,
		Port:          port,
		ProtocolKind:  protoKind,
		PinnedIP:      pinnedIP.String(),
		AllResolvedIP: allResolved,
	}

	grpName, isHybrid := curveName(pqcState.CurveID)
	obs.TLS.Version = tlsVersionName(pqcState.Version)
	obs.TLS.CipherSuite = tls.CipherSuiteName(pqcState.CipherSuite)
	obs.TLS.NegotiatedGroup = grpName
	obs.TLS.IsHybridMLKEM = isHybrid
	obs.TLS.ALPN = pqcState.NegotiatedProtocol
	obs.TLS.ChainVerifiedSystem = verified
	obs.TLS.VerifyError = verifyErr
	obs.TLS.HandshakeMs = pqcMs
	obs.TLS.GroupsOffered = offeredNames

	// Optional classical comparison against the SAME pinned IP (never silently drop failure)
	var classicalNote string
	if _, clsWire, clsMs, _, _, clsErr := dialPinnedTLS(ctx, pinnedIP, host, port, protoKind, classicalCurves); clsErr == nil {
		obs.TLS.ClassicalHandshakeMs = clsMs
		obs.HandshakeWire.Classical = &clsWire
		if pqcWire.ClientHelloRecordBytes > 0 && clsWire.ClientHelloRecordBytes > 0 {
			delta := pqcWire.ClientHelloRecordBytes - clsWire.ClientHelloRecordBytes
			obs.HandshakeWire.ClientHelloDeltaBytes = &delta
		}
	} else {
		classicalNote = fmt.Sprintf("Classical comparison handshake was not completed (%v); ClientHello delta bytes omitted.", clsErr)
	}

	obs.HandshakeWire.PQC = pqcWire

	// Honest wire-level ClientHello & HRR observation (no guessing)
	switch {
	case pqcWire.ParseIncomplete || pqcWire.ClientHelloRecordBytes == 0:
		obs.HandshakeWire.MTURiskLevel = "unknown"
		obs.HandshakeWire.Observation = "Exact ClientHello/ServerHello wire frames could not be completely parsed."
	case pqcWire.HelloRetryObserved:
		obs.HandshakeWire.MTURiskLevel = "watch"
		obs.HandshakeWire.Observation = fmt.Sprintf("Observed a real TLS 1.3 HelloRetryRequest (HRR) frame on the wire (initial ClientHello record: %d bytes; total ClientHello flights: %d). Supporting X25519MLKEM768 avoids this extra handshake round-trip for modern browsers.", pqcWire.ClientHelloRecordBytes, pqcWire.ClientHelloCount)
	case pqcWire.ClientHelloRecordBytes > 1460:
		obs.HandshakeWire.MTURiskLevel = "elevated"
		obs.HandshakeWire.Observation = fmt.Sprintf("Initial ClientHello TLS record measured %d bytes (above typical 1,460B TCP MSS on 1,500B Ethernet MTU). Actual TCP fragmentation depends on path MTU; keep classical fallback enabled for strict corporate middleboxes.", pqcWire.ClientHelloRecordBytes)
	case pqcWire.ClientHelloRecordBytes > 1200:
		obs.HandshakeWire.MTURiskLevel = "watch"
		obs.HandshakeWire.Observation = fmt.Sprintf("Initial ClientHello TLS record measured %d bytes — near common PPPoE/VPN MTU limits.", pqcWire.ClientHelloRecordBytes)
	default:
		obs.HandshakeWire.MTURiskLevel = "low"
		obs.HandshakeWire.Observation = fmt.Sprintf("Initial ClientHello TLS record measured %d bytes (fits inside a single typical 1,460B TCP segment).", pqcWire.ClientHelloRecordBytes)
	}

	// HTTPS-only Edge/CDN header inspection (pinned IP, no redirects, explicit tri-state reporting)
	obs.EdgeVsOrigin.EdgeSignals = []string{}
	obs.EdgeVsOrigin.HSTS = "unknown"
	obs.EdgeVsOrigin.HTTP3Advertised = "unknown"
	if protoKind == "https" {
		httpOk, httpErr, cdn, srv, sigs, hsts, h3 := probePinnedHTTPHeaders(ctx, pinnedIP, host, port)
		if !httpOk {
			obs.EdgeVsOrigin.HTTPProbeStatus = "failed"
			obs.EdgeVsOrigin.HTTPProbeError = httpErr
			obs.EdgeVsOrigin.Summary = fmt.Sprintf("HTTP HEAD header inspection failed on %s (%s). CDN presence, HSTS, and HTTP/3 status are unknown.", pinnedIP.String(), httpErr)
		} else {
			obs.EdgeVsOrigin.HTTPProbeStatus = "ok"
			obs.EdgeVsOrigin.CDNDetected = cdn
			obs.EdgeVsOrigin.ServerHeader = srv
			obs.EdgeVsOrigin.EdgeSignals = sigs
			if hsts {
				obs.EdgeVsOrigin.HSTS = "enabled"
			} else {
				obs.EdgeVsOrigin.HSTS = "not_set"
			}
			if h3 {
				obs.EdgeVsOrigin.HTTP3Advertised = "advertised"
			} else {
				obs.EdgeVsOrigin.HTTP3Advertised = "not_detected"
			}
			obs.EdgeVsOrigin.OriginVisibilityWarning = cdn != ""
			if cdn != "" {
				obs.EdgeVsOrigin.Summary = fmt.Sprintf("Detected %s terminating the public TLS connection on %s. External probes cannot verify whether the %s → Origin leg negotiates ML-KEM; run the offline Go probe directly on the origin server.", cdn, pinnedIP.String(), cdn)
			} else {
				obs.EdgeVsOrigin.Summary = fmt.Sprintf("No known CDN signature header was observed on %s. Absence of a CDN header does not prove direct origin termination (reverse proxies may strip headers).", pinnedIP.String())
			}
		}
	} else {
		obs.EdgeVsOrigin.HTTPProbeStatus = "skipped"
		obs.EdgeVsOrigin.Summary = fmt.Sprintf("Non-HTTPS TLS port (%d / %s): HTTP/HSTS/CDN edge checks are skipped.", port, protoKind)
	}

	// DER X.509 Chrome 2027 Analysis
	obs.Chrome2027 = AnalyzeDERChain(pqcState.PeerCertificates)

	obs.Limitations = []string{
		fmt.Sprintf("Observation reflects a single client profile connecting to pinned IP %s at %s.", pinnedIP.String(), obs.ScannedAt),
		"Other DNS A/AAAA records, Geo-routed CDN PoPs, or different client cipher/group lists may negotiate differently.",
		"Classical X.509 authentication does not make a site unsafe today; hybrid ML-KEM protects session confidentiality against Harvest-Now-Decrypt-Later.",
	}
	if classicalNote != "" {
		obs.Limitations = append(obs.Limitations, classicalNote)
	}

	return obs, nil
}
