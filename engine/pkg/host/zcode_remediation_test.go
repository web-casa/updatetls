package host

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEvaluateWindowsSchannelDWORDAllOnes(t *testing.T) {
	osInfo := WindowsVersionInfo{
		SupportsTLS13:        true,
		TLS13DefaultEnabled:  true,
		LegacyTLS10DefaultOn: true,
		SchannelPQCCapability: "supported",
	}
	// Standard Windows IIS Crypto / GPO uses 0xffffffff for Enabled=1
	snap := WindowsSchannelSnapshot{
		OS:                           osInfo,
		TLS13ServerEnabled:           RegistryDWordState{State: "value", Value: 0xffffffff},
		TLS13ServerDisabledByDefault: RegistryDWordState{State: "value", Value: 0},
		TLS10ServerEnabled:           RegistryDWordState{State: "value", Value: 0xffffffff},
		TLS10ServerDisabledByDefault: RegistryDWordState{State: "value", Value: 0},
	}
	res := EvaluateWindowsSchannel(snap)
	if res.TLS13Effective != "explicitly_enabled" {
		t.Fatalf("expected TLS13Effective=explicitly_enabled for 0xffffffff, got %q", res.TLS13Effective)
	}
	if res.LegacyTLSRisk != "explicitly_enabled" {
		t.Fatalf("expected LegacyTLSRisk=explicitly_enabled for 0xffffffff, got %q", res.LegacyTLSRisk)
	}

	// DisabledByDefault=0xffffffff must disable TLS 1.3
	snap2 := WindowsSchannelSnapshot{
		OS:                           osInfo,
		TLS13ServerEnabled:           RegistryDWordState{State: "value", Value: 0xffffffff},
		TLS13ServerDisabledByDefault: RegistryDWordState{State: "value", Value: 0xffffffff},
	}
	res2 := EvaluateWindowsSchannel(snap2)
	if res2.TLS13Effective != "explicitly_disabled" {
		t.Fatalf("expected TLS13Effective=explicitly_disabled for DisabledByDefault=0xffffffff, got %q", res2.TLS13Effective)
	}
}

func TestParseProcMapsPreservesAddrRange(t *testing.T) {
	dir := t.TempDir()
	mapsFile := filepath.Join(dir, "maps")
	content := "7f1234500000-7f1234600000 r-xp 00000000 fd:01 123456 /usr/lib/x86_64-linux-gnu/libssl.so.3\n"
	if err := os.WriteFile(mapsFile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	libs, err := ParseProcMapsCryptoLibs(mapsFile)
	if err != nil {
		t.Fatalf("ParseProcMapsCryptoLibs failed: %v", err)
	}
	if len(libs) != 1 {
		t.Fatalf("expected 1 lib, got %d", len(libs))
	}
	if libs[0].AddrRange != "7f1234500000-7f1234600000" {
		t.Fatalf("expected AddrRange preserved, got %q", libs[0].AddrRange)
	}
}

func TestExtractStaticOpenSSLVersionMultiMarkerAndHighestPatch(t *testing.T) {
	// Without C implementation marker, plain text must NOT match
	plain := []byte("Documentation mentions OpenSSL 3.5.1 in passing")
	if got := extractStaticOpenSSLVersion(plain); got != "" {
		t.Fatalf("expected empty without C impl marker, got %q", got)
	}
	// With C impl marker, highest patch version wins
	bin := []byte("ossl_prov_ OpenSSL 3.5.0 ... OpenSSL 3.5.4 ... OpenSSL 3.0.15")
	if got := extractStaticOpenSSLVersion(bin); got != "3.5.4" {
		t.Fatalf("expected highest version 3.5.4, got %q", got)
	}
}
