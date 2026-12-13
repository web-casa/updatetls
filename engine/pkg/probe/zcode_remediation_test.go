package probe

import (
	"context"
	"net"
	"testing"

	"github.com/miekg/dns"
	"github.com/updatetls/updatetls/engine/pkg/host"
)

func TestProbeDNSSecurityNODATAAdBitNotFalsePositive(t *testing.T) {
	// Spin up a local mock DNS server returning AD=1 with EMPTY Answer for DS/DNSKEY (RFC 6840 §5.7 unsigned delegation NODATA)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	srv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.AuthenticatedData = true // Validating resolver proves NODATA for unsigned delegation
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	defer func() { _ = srv.Shutdown() }()

	obs := ProbeDNSSecurity(context.Background(), "unsigned.example", 443, "https", pc.LocalAddr().String())
	if obs.DNSSEC.ADBitObserved {
		t.Fatalf("P1-3 regression: NODATA with AD=1 and empty DS/DNSKEY answer must NOT set ADBitObserved=true")
	}
	if obs.DNSSEC.Status == "observed_ad_from_configured_resolver" {
		t.Fatalf("P1-3 regression: unsigned delegation falsely reported as observed_ad_from_configured_resolver")
	}
}

func TestBuildELFCryptoFindingConsumesPEHints(t *testing.T) {
	owner := host.ProcessOwner{
		PID:         42,
		Comm:        "node",
		ExePath:     `C:\Program Files\nodejs\node.exe`,
		CryptoHints: []string{"static_openssl:3.5.2"},
	}
	f := buildELFCryptoFinding("elf-node-42", owner)
	if f.EvidenceState != "capable" {
		t.Fatalf("expected PE static_openssl:3.5.2 to produce EvidenceState=capable, got %q (label=%q)", f.EvidenceState, f.EvidenceLabel)
	}

	ownerLegacy := host.ProcessOwner{
		PID:         43,
		Comm:        "legacyapp",
		ExePath:     `C:\app\legacy.exe`,
		CryptoHints: []string{"imports_legacy_openssl_dll"},
	}
	f2 := buildELFCryptoFinding("elf-legacy-43", ownerLegacy)
	if f2.EvidenceState != "classical_only" {
		t.Fatalf("expected imports_legacy_openssl_dll to produce classical_only, got %q", f2.EvidenceState)
	}
}

func TestTLSRecordStrictTLS13NoCCS(t *testing.T) {
	p := &recordStreamParser{isClientWrite: false, nonHRRSHFound: true}
	// Record header: ContentType=23 (Application Data), version=0x0303, len=4, payload=0x01020304
	rec := []byte{23, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4}
	p.feed(rec)
	if !p.encrypted {
		t.Fatalf("expected recType=23 after nonHRRSHFound to mark parser encrypted")
	}
	if len(p.rawRecBuf) != 0 || len(p.hsBuf) != 0 {
		t.Fatalf("expected buffers cleared after switching to encrypted")
	}
}
