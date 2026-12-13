package tlcp

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestWireProbeTimeoutIsProbeFailed(t *testing.T) {
	// Blackhole TCP listener that accepts and never responds
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, aErr := ln.Accept()
		if aErr == nil {
			time.Sleep(2 * time.Second)
			_ = conn.Close()
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	obs := ProbeTLCPWire(ctx, "127.0.0.1", "localhost", tcpAddr.Port)
	if obs.Status != "probe_failed" {
		t.Fatalf("P1-4 regression: timed-out TLCP wire probe must return probe_failed, got %q (summary=%s)", obs.Status, obs.Summary)
	}
}

func TestGMCertRejectsTruncatedPEM(t *testing.T) {
	truncated := []byte("-----BEGIN CERTIFICATE-----\nMIIBtruncatedwithoutend")
	res := InspectPEMCertificate(truncated, "sign", time.Now().UTC())
	if res.StructureValid {
		t.Fatalf("expected truncated PEM to fail validation")
	}
	if res.ParseError == "" {
		t.Fatalf("expected ParseError for truncated PEM")
	}
}
