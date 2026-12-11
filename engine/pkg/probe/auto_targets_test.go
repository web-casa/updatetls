package probe

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/updatetls/updatetls/engine/pkg/host"
)

func TestDiscoverAutoLoopbackTargets(t *testing.T) {
	listeners := []host.ListenerEntry{
		// Dual-stack sshd on 0.0.0.0:22 and [::]:22 -> deduplicated to single IPv4 loopback target
		{Family: "tcp", IP: "0.0.0.0", Port: 22, Wildcard: true},
		{Family: "tcp6", IP: "::", Port: 22, Wildcard: true},
		// IPv6-only wildcard HTTPS on [::]:443 -> [::1]:443
		{Family: "tcp6", IP: "::", Port: 443, Wildcard: true},
		// Explicit custom IPv4 loopback Postgres on 127.0.0.2:5432
		{Family: "tcp", IP: "127.0.0.2", Port: 5432, Wildcard: false},
		// Private LAN-only MySQL on 10.10.0.5:3306 (NOT loopback, NOT wildcard) -> must be skipped!
		{Family: "tcp", IP: "10.10.0.5", Port: 3306, Wildcard: false},
		// Plaintext dev HTTP port 8080 -> must be skipped!
		{Family: "tcp", IP: "0.0.0.0", Port: 8080, Wildcard: true},
		// Implicit SMTPS on 127.0.0.1:465 -> tls://127.0.0.1:465
		{Family: "tcp", IP: "127.0.0.1", Port: 465, Wildcard: false},
	}

	got := discoverAutoLoopbackTargets(listeners, false)
	want := []string{
		"https://[::1]:443",
		"ssh://127.0.0.1:22",
		"postgres://127.0.0.2:5432?mode=auto",
		"tls://127.0.0.1:465",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("discoverAutoLoopbackTargets() = %v, want %v", got, want)
	}
}

func TestRunHostAuditSelectiveFormats(t *testing.T) {
	fakeProc := filepath.Join(t.TempDir(), "proc")
	if err := os.MkdirAll(filepath.Join(fakeProc, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(fakeProc, "net", "tcp"), []byte("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"), 0o644)
	_ = os.WriteFile(filepath.Join(fakeProc, "net", "tcp6"), []byte("  sl  local_address                         rem_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"), 0o644)

	outDir := filepath.Join(t.TempDir(), "audit-out")
	_, err := RunHostAudit(ProbeOptions{
		OutDir:   outDir,
		Formats:  []string{"html", "cdx"},
		NoExec:   true,
		ProcRoot: fakeProc,
	})
	if err != nil {
		t.Fatalf("RunHostAudit with Formats failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "report.html")); err != nil {
		t.Fatalf("expected report.html: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "cbom.cyclonedx.json")); err != nil {
		t.Fatalf("expected cbom.cyclonedx.json: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "report.json")); !os.IsNotExist(err) {
		t.Fatalf("expected report.json not to be written when Formats=[html,cdx]")
	}
}

func TestBuildELFCryptoFindingStaticOpenSSL(t *testing.T) {
	f35 := buildELFCryptoFinding("proc-elf-crypto-nginx-abc", host.ProcessOwner{
		PID:         1234,
		Comm:        "nginx",
		ExePath:     "/usr/sbin/nginx",
		CryptoHints: []string{"hint:openssl-static-with-mlkem:3.5.5 (static .rodata markers)"},
	})
	if f35.EvidenceState != "capable" {
		t.Fatalf("expected static OpenSSL 3.5.5 nginx to be capable, got %s (%s)", f35.EvidenceState, f35.EvidenceLabel)
	}
	if f35.EvidenceModel == nil || f35.EvidenceModel.Capability.Status != "inferred" {
		t.Fatalf("expected Capability.Status=inferred for static .rodata hint, got %+v", f35.EvidenceModel)
	}

	f30 := buildELFCryptoFinding("proc-elf-crypto-nginx-old", host.ProcessOwner{
		PID:         1235,
		Comm:        "nginx",
		ExePath:     "/usr/sbin/nginx",
		CryptoHints: []string{"hint:openssl-static-pre35:3.0.15 (static .rodata markers)"},
	})
	if f30.EvidenceState != "unknown" {
		t.Fatalf("expected static OpenSSL 3.0.15 nginx to be unknown (<3.5), got %s", f30.EvidenceState)
	}
}
