package cfgparse

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNginxParserIncludesCyclesAndSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "nginx")
	outside := filepath.Join(base, "secret.conf")
	_ = os.WriteFile(outside, []byte("ssl_ecdh_curve P-256;\n"), 0o600)

	_ = os.MkdirAll(filepath.Join(root, "conf.d"), 0o700)
	// Valid repeated include snippet (must NOT be rejected by active-stack cycle detector)
	_ = os.WriteFile(filepath.Join(root, "tls_common.inc"), []byte("ssl_protocols TLSv1.2 TLSv1.3;\n"), 0o600)
	// Symlink attempting to escape os.Root
	_ = os.Symlink(outside, filepath.Join(root, "conf.d", "escape.conf"))
	// Legitimate server block with legacy curve lock + repeated include
	_ = os.WriteFile(filepath.Join(root, "conf.d", "site.conf"), []byte(`
server {
    listen 443 ssl;
    include tls_common.inc;
    ssl_ecdh_curve X25519:prime256v1;
}
`), 0o600)
	// Cyclic include
	_ = os.WriteFile(filepath.Join(root, "conf.d", "cycle.conf"), []byte("include conf.d/cycle.conf;\n"), 0o600)

	mainConf := `
http {
    include tls_common.inc;
    include conf.d/*.conf;
    include /etc/shadow;
}
`
	_ = os.WriteFile(filepath.Join(root, "nginx.conf"), []byte(mainConf), 0o600)

	res, err := ParseNginxConfig(root, "nginx.conf")
	if err != nil {
		t.Fatal(err)
	}
	if !res.HasTLS13 || !res.HasLegacyCurveLock || res.HasExplicitMLKEM {
		t.Fatalf("unexpected nginx flags: %+v", res)
	}
	// Verify symlink escape, cycle, and out-of-root include were surfaced in IncompleteIncludes
	if len(res.IncompleteIncludes) < 3 {
		t.Fatalf("expected >= 3 incomplete include warnings (escape, cycle, out-of-root), got %v", res.IncompleteIncludes)
	}
	// Verify repeated include of tls_common.inc was processed twice (http & http > server)
	protoCount := 0
	for _, d := range res.Directives {
		if d.Name == "ssl_protocols" {
			protoCount++
		}
	}
	if protoCount != 2 {
		t.Fatalf("expected repeated legitimate include to emit 2 ssl_protocols directives, got %d", protoCount)
	}
}

func TestSSHDParserFirstMatchAndModifiers(t *testing.T) {
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "sshd_config.d"), 0o700)
	// Pi P1-4: Match block inside an early Include MUST NOT poison parent top-level KexAlgorithms!
	_ = os.WriteFile(filepath.Join(root, "sshd_config.d", "05-match.conf"), []byte("Match User git\n  KexAlgorithms curve25519-sha256\n"), 0o600)
	_ = os.WriteFile(filepath.Join(root, "sshd_config.d", "10-pqc.conf"), []byte("KexAlgorithms +mlkem768x25519-sha256 # ops comment\n"), 0o600)
	_ = os.WriteFile(filepath.Join(root, "sshd_config.d", "20-legacy.conf"), []byte("KexAlgorithms curve25519-sha256\n"), 0o600)
	_ = os.WriteFile(filepath.Join(root, "sshd_config"), []byte(`
Include sshd_config.d/*.conf
KexAlgorithms diffie-hellman-group14-sha256
Match User ops
  KexAlgorithms mlkem768x25519-sha256
Match all
  KexAlgorithms sntrup761x25519-sha512
`), 0o600)

	res, err := ParseSSHDConfig(root, "sshd_config")
	if err != nil {
		t.Fatal(err)
	}
	if res.EffectiveKex == nil || res.EffectiveKex.RawValue != "+mlkem768x25519-sha256" || res.EffectiveKex.Modifier != "+" {
		t.Fatalf("expected first-match-wins +mlkem768x25519-sha256 (with inline comment stripped & unaffected by 05-match.conf), got %+v", res.EffectiveKex)
	}
	if !res.HasMatchBlocks || len(res.AllKexDirectives) != 6 {
		t.Fatalf("expected Match block + 6 total KexAlgorithms entries, got %+v", res)
	}
	// Verify Match all reset InMatchBlock back to false for the last directive
	if res.AllKexDirectives[5].InMatchBlock {
		t.Fatalf("expected Match all to reset InMatchBlock=false, got %+v", res.AllKexDirectives[5])
	}
}

func TestPostgresParserLastWinsAndAutoConf(t *testing.T) {
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "conf.d"), 0o700)
	_ = os.WriteFile(filepath.Join(root, "conf.d", "01-tls.conf"), []byte("ssl = on\nssl_min_protocol_version = 'TLSv1.2'\n"), 0o600)
	_ = os.WriteFile(filepath.Join(root, "conf.d", "02-pqc.conf"), []byte("ssl_min_protocol_version = 'TLSv1.3'\nssl_groups = 'X25519:prime256v1'\n"), 0o600)
	_ = os.WriteFile(filepath.Join(root, "postgresql.conf"), []byte("ssl = off\ninclude_dir = 'conf.d'\n"), 0o600)
	// ALTER SYSTEM writes postgresql.auto.conf which overrides postgresql.conf
	_ = os.WriteFile(filepath.Join(root, "postgresql.auto.conf"), []byte("ssl_groups = 'X25519MLKEM768:X25519'\n"), 0o600)

	res, err := ParsePostgresConfig(root, "postgresql.conf")
	if err != nil {
		t.Fatal(err)
	}
	if !res.AutoConfLoaded {
		t.Fatal("expected postgresql.auto.conf to be loaded")
	}
	if res.Effective["ssl"].Value != "on" || res.Effective["ssl_min_protocol_version"].Value != "TLSv1.3" || res.Effective["ssl_groups"].Value != "X25519MLKEM768:X25519" {
		t.Fatalf("unexpected effective PG directives: %+v", res.Effective)
	}
}

func TestPostgresParserSplitDataDirectoryAutoConf(t *testing.T) {
	etcDir := t.TempDir()
	dataDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(etcDir, "postgresql.conf"), []byte("data_directory = '"+dataDir+"'\nssl = on\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dataDir, "postgresql.auto.conf"), []byte("ssl_groups = 'X25519MLKEM768:X25519'\n"), 0o600)

	res, err := ParsePostgresConfig(etcDir, "postgresql.conf")
	if err != nil {
		t.Fatal(err)
	}
	if !res.AutoConfLoaded || res.DataDirectory != dataDir {
		t.Fatalf("expected split data_directory auto.conf to load, got %+v", res)
	}
	if res.Effective["ssl_groups"].Value != "X25519MLKEM768:X25519" {
		t.Fatalf("expected ssl_groups from data_directory/postgresql.auto.conf, got %+v", res.Effective)
	}
}

func TestSSHDParserUsrMergeDropIns(t *testing.T) {
	vendorRoot := t.TempDir()
	adminDropIn := t.TempDir()
	_ = os.WriteFile(filepath.Join(adminDropIn, "00-admin.conf"), []byte("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"), 0o600)
	_ = os.WriteFile(filepath.Join(vendorRoot, "sshd_config"), []byte("Include "+adminDropIn+"/*.conf\nKexAlgorithms curve25519-sha256\n"), 0o600)

	res, err := ParseSSHDConfigWithDropIns(vendorRoot, "sshd_config", adminDropIn)
	if err != nil {
		t.Fatal(err)
	}
	if res.EffectiveKex == nil || res.EffectiveKex.RawValue != "mlkem768x25519-sha256,curve25519-sha256" {
		t.Fatalf("expected admin drop-in first-match-wins over vendor sshd_config, got %+v", res.EffectiveKex)
	}
	if len(res.IncompleteIncludes) != 0 {
		t.Fatalf("expected zero incomplete include warnings for handled admin drop-in, got %+v", res.IncompleteIncludes)
	}
}

func TestCaddyApacheHAProxyConfigParsers(t *testing.T) {
	base := t.TempDir()

	// 1. Caddyfile with legacy curve lock + unexpanded import (Codex P2-6)
	caddyDir := filepath.Join(base, "caddy")
	_ = os.MkdirAll(caddyDir, 0o755)
	_ = os.WriteFile(filepath.Join(caddyDir, "Caddyfile"), []byte("import snippets/*.caddy\nexample.com {\n  tls {\n    curves x25519 secp384r1\n    protocols tls1.2 tls1.3\n  }\n}\n"), 0o644)
	cRes, err := ParseCaddyConfig(caddyDir, "Caddyfile")
	if err != nil || !cRes.HasLegacyCurveLock || cRes.HasTLS13Disabled || len(cRes.IncompleteIncludes) == 0 {
		t.Fatalf("unexpected Caddy parse result: %+v err=%v", cRes, err)
	}

	// 2. Apache SSL config with explicit ML-KEM Groups
	apacheDir := filepath.Join(base, "apache2")
	_ = os.MkdirAll(filepath.Join(apacheDir, "mods-enabled"), 0o755)
	_ = os.WriteFile(filepath.Join(apacheDir, "mods-enabled", "ssl.conf"), []byte("SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\nSSLOpenSSLConfCmd Groups X25519MLKEM768:X25519\n"), 0o644)
	aRes, err := ParseApacheConfig(apacheDir)
	if err != nil || !aRes.HasExplicitMLKEM || aRes.HasLegacyCurveLock || aRes.HasTLS13Disabled {
		t.Fatalf("unexpected Apache parse result: %+v err=%v", aRes, err)
	}

	// 3. HAProxy config with TLS 1.3 disabled + inline classical bind curves
	hapDir := filepath.Join(base, "haproxy")
	_ = os.MkdirAll(hapDir, 0o755)
	_ = os.WriteFile(filepath.Join(hapDir, "haproxy.cfg"), []byte("global\n  ssl-default-bind-options no-tlsv13\nfrontend https\n  bind *:443 ssl crt /etc/ssl/site.pem curves X25519:P-256\n"), 0o644)
	hRes, err := ParseHAProxyConfig(hapDir, "haproxy.cfg")
	if err != nil || !hRes.HasTLS13Disabled || !hRes.HasLegacyCurveLock {
		t.Fatalf("unexpected HAProxy parse result: %+v err=%v", hRes, err)
	}
}
