//go:build !tongsuo

package tlcp

import (
	"context"
	"testing"
)

func TestPureGoStrictModeReturnsAdapterRequired(t *testing.T) {
	obs := ProbeWithOptions(context.Background(), ProbeOptions{
		DialHost:     "127.0.0.1",
		ServerName:   "gm.example.cn",
		Port:         443,
		Mode:         ModeTLCP,
		StrictVerify: true,
	})
	if obs.Status != "adapter_required" || obs.CertVerified {
		t.Fatalf("pure-Go strict TLCP MUST return adapter_required (never unverified wire-probe), got %+v", obs)
	}

	obs8998 := ProbeWithOptions(context.Background(), ProbeOptions{
		DialHost: "127.0.0.1",
		Port:     443,
		Mode:     ModeRFC8998,
	})
	if obs8998.Status != "adapter_required" {
		t.Fatalf("pure-Go RFC 8998 MUST return adapter_required, got %+v", obs8998)
	}
}
