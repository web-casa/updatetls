package cfgparse

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParsePostgresConfigHostRootSandbox(t *testing.T) {
	// Create a fake hostRoot and a separate outside directory that MUST NOT be readable.
	hostDir := t.TempDir()
	outsideDir := t.TempDir()

	// Outside directory has a bait postgresql.auto.conf
	if err := os.WriteFile(filepath.Join(outsideDir, "postgresql.auto.conf"), []byte("ssl = 'off'\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Confined hostRoot has /etc/postgresql/16/main/postgresql.conf and /var/lib/postgresql/16/main/postgresql.auto.conf
	pgConfDir := filepath.Join(hostDir, "etc", "postgresql", "16", "main")
	pgDataDir := filepath.Join(hostDir, "var", "lib", "postgresql", "16", "main")
	if err := os.MkdirAll(pgConfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(pgDataDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Case 1: Malicious data_directory pointing to outsideDir MUST NOT escape hostRoot.
	malConf := "ssl = 'on'\ndata_directory = '" + outsideDir + "'\n"
	if err := os.WriteFile(filepath.Join(pgConfDir, "postgresql.conf"), []byte(malConf), 0o600); err != nil {
		t.Fatal(err)
	}
	hostRoot, err := os.OpenRoot(hostDir)
	if err != nil {
		t.Fatal(err)
	}
	defer hostRoot.Close()

	res, err := ParsePostgresConfigInHostRoot(pgConfDir, "postgresql.conf", hostRoot, "/etc/postgresql/16/main")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.AutoConfLoaded {
		t.Fatalf("P0-1 regression: postgresql.auto.conf was loaded from outside --host-root!")
	}
	if d, ok := res.Effective["ssl"]; !ok || d.Value != "on" {
		t.Fatalf("expected ssl=on from confined config, got %+v", d)
	}

	// Case 2: Legitimate host-perspective data_directory inside hostRoot MUST be loaded safely.
	okConf := "ssl = 'on'\ndata_directory = '/var/lib/postgresql/16/main'\n"
	if err := os.WriteFile(filepath.Join(pgConfDir, "postgresql.conf"), []byte(okConf), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pgDataDir, "postgresql.auto.conf"), []byte("ssl_groups = 'X25519MLKEM768:X25519'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res2, err := ParsePostgresConfigInHostRoot(pgConfDir, "postgresql.conf", hostRoot, "/etc/postgresql/16/main")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res2.AutoConfLoaded {
		t.Fatalf("expected postgresql.auto.conf to be loaded inside hostRoot, incomplete=%v", res2.IncompleteIncludes)
	}
	if grp := res2.Effective["ssl_groups"].Value; grp != "X25519MLKEM768:X25519" {
		t.Fatalf("expected ssl_groups from confined auto.conf, got %q", grp)
	}
}

func TestSafeRootReaderLogicalHostRootIncludes(t *testing.T) {
	hostDir := t.TempDir()
	ngxDir := filepath.Join(hostDir, "etc", "nginx")
	confD := filepath.Join(ngxDir, "conf.d")
	if err := os.MkdirAll(confD, 0o755); err != nil {
		t.Fatal(err)
	}
	mainConf := "http {\n  include /etc/nginx/conf.d/*.conf;\n  include /etc/shadow;\n}\n"
	subConf := "server {\n  ssl_protocols TLSv1.3;\n  ssl_conf_command Curves X25519MLKEM768:X25519;\n}\n"
	if err := os.WriteFile(filepath.Join(ngxDir, "nginx.conf"), []byte(mainConf), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confD, "site.conf"), []byte(subConf), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := ParseNginxConfigWithLogical(ngxDir, "nginx.conf", "/etc/nginx")
	if err != nil {
		t.Fatalf("ParseNginxConfigWithLogical failed: %v", err)
	}
	if !res.HasTLS13 || !res.HasExplicitMLKEM {
		t.Fatalf("expected LogicalRootDir include + Curves MLKEM to be parsed, got HasTLS13=%v HasExplicitMLKEM=%v", res.HasTLS13, res.HasExplicitMLKEM)
	}
	foundShadowWarning := false
	for _, w := range res.IncompleteIncludes {
		if strings.Contains(w, "/etc/shadow") {
			foundShadowWarning = true
		}
	}
	if !foundShadowWarning {
		t.Fatalf("expected out-of-root /etc/shadow include to remain blocked and logged in IncompleteIncludes: %v", res.IncompleteIncludes)
	}
}

func TestApacheSSLProtocolTLS12OnlyDisablesTLS13(t *testing.T) {
	dir := t.TempDir()
	confD := filepath.Join(dir, "conf.d")
	if err := os.MkdirAll(confD, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confD, "ssl.conf"), []byte("SSLProtocol TLSv1.2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := ParseApacheConfig(dir)
	if err != nil {
		t.Fatalf("ParseApacheConfig failed: %v", err)
	}
	if !res.HasTLS13Disabled {
		t.Fatalf("expected SSLProtocol TLSv1.2 to set HasTLS13Disabled=true")
	}
}
