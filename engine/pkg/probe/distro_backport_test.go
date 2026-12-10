package probe

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHostRootDistroBackportRuleEvaluated(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "lib", "apk", "db"), 0o755); err != nil {
		t.Fatal(err)
	}
	osRelease := "NAME=\"Rocky Linux\"\nID=\"rocky\"\nVERSION_ID=\"9.6\"\nPRETTY_NAME=\"Rocky Linux 9.6 (Blue Onyx)\"\n"
	if err := os.WriteFile(filepath.Join(root, "etc", "os-release"), []byte(osRelease), 0o644); err != nil {
		t.Fatal(err)
	}
	// Simulate an installed openssl-libs 3.2.2-6.el9_6 package readable via pure-Go DB under --host-root
	apkDB := "P:openssl-libs\nV:3.2.2-6.el9_6\n\n"
	if err := os.WriteFile(filepath.Join(root, "lib", "apk", "db", "installed"), []byte(apkDB), 0o644); err != nil {
		t.Fatal(err)
	}

	hRoot, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer hRoot.Close()
	if got := readNormalizedDistroAt(hRoot); got != "rocky-9" {
		t.Fatalf("readNormalizedDistroAt: got %q want %q", got, "rocky-9")
	}

	rep, err := RunHostAudit(ProbeOptions{
		HostRoot: root,
		NoExec:   true,
	})
	if err != nil {
		t.Fatalf("RunHostAudit failed: %v", err)
	}
	var found *AuditFinding
	for i := range rep.Findings {
		if strings.Contains(rep.Findings[i].ID, "openssl-libs") {
			found = &rep.Findings[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("expected openssl-libs package finding, got %+v", rep.Findings)
	}
	if !strings.Contains(found.EvidenceDetail, "rule=openssl-el9-possible-backport") {
		t.Fatalf("expected distro-specific EL9 backport rule to fire, got detail=%q label=%q", found.EvidenceDetail, found.EvidenceLabel)
	}
	if found.EvidenceState != "unknown" {
		t.Fatalf("backport finding must stay conservative (evidenceState=unknown), got %q", found.EvidenceState)
	}
}
