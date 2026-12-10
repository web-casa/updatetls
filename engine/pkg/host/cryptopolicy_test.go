package host

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestInspectSystemCryptoPolicy_Rocky9DefaultVsEL10AndSymlinkConfinement(t *testing.T) {
	// Case 1: Rocky Linux 9 DEFAULT — OpenSSL 3.5.9 installed, but opensslcnf.config pins classical Groups!
	root9 := t.TempDir()
	mustWrite := func(base, rel, content string) {
		t.Helper()
		full := filepath.Join(base, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite(root9, "etc/crypto-policies/state/current", "DEFAULT\n")
	mustWrite(root9, "usr/share/crypto-policies/DEFAULT/opensslcnf.config", `
CipherString = @SECLEVEL=2:kEECDH:kRSA
Groups = *X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048
`)
	if err := os.MkdirAll(filepath.Join(root9, "etc/crypto-policies/back-ends"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Real RHEL/Rocky layout: absolute symlink to /usr/share/crypto-policies/DEFAULT/opensslcnf.config
	if err := os.Symlink("/usr/share/crypto-policies/DEFAULT/opensslcnf.config", filepath.Join(root9, "etc/crypto-policies/back-ends/opensslcnf.config")); err != nil {
		t.Fatal(err)
	}

	res9 := InspectSystemCryptoPolicy(root9)
	if res9 == nil {
		t.Fatal("expected non-nil SystemCryptoPolicyResult for Rocky 9 fixture")
	}
	if res9.ActivePolicy != "DEFAULT" || res9.OpenSSLTLSState != "classical_pinned" {
		t.Fatalf("Rocky 9 DEFAULT must report classical_pinned, got %+v", res9)
	}
	if len(res9.OpenSSLPQCGroups) != 0 {
		t.Fatalf("Rocky 9 DEFAULT must have 0 PQC groups, got %v", res9.OpenSSLPQCGroups)
	}

	// Case 2: EL10 / Fedora 44 DEFAULT or EL9 DEFAULT:PQ — enables X25519MLKEM768 & mldsa65
	root10 := t.TempDir()
	mustWrite(root10, "etc/crypto-policies/state/current", "DEFAULT:PQ\n")
	mustWrite(root10, "usr/share/crypto-policies/DEFAULT-PQ/opensslcnf.config", `
Groups = *?X25519MLKEM768:?SecP256r1MLKEM768/*X25519:secp256r1
SignatureAlgorithms = ?mldsa44:?mldsa65:ECDSA+SHA256
`)
	mustWrite(root10, "usr/share/crypto-policies/DEFAULT-PQ/opensshserver.config", `
CRYPTO_POLICY='-oKexAlgorithms=mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256'
`)
	if err := os.MkdirAll(filepath.Join(root10, "etc/crypto-policies/back-ends"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink("/usr/share/crypto-policies/DEFAULT-PQ/opensslcnf.config", filepath.Join(root10, "etc/crypto-policies/back-ends/opensslcnf.config"))
	_ = os.Symlink("/usr/share/crypto-policies/DEFAULT-PQ/opensshserver.config", filepath.Join(root10, "etc/crypto-policies/back-ends/opensshserver.config"))

	res10 := InspectSystemCryptoPolicy(root10)
	if res10 == nil || res10.OpenSSLTLSState != "pqc_enabled" {
		t.Fatalf("DEFAULT:PQ must report pqc_enabled, got %+v", res10)
	}
	if len(res10.OpenSSLPQCGroups) < 2 || res10.OpenSSLPQCGroups[0] != "X25519MLKEM768" {
		t.Fatalf("expected X25519MLKEM768 in OpenSSLPQCGroups, got %v", res10.OpenSSLPQCGroups)
	}
	if len(res10.SSHPQCKex) < 1 || res10.SSHPQCKex[0] != "mlkem768x25519-sha256" {
		t.Fatalf("expected mlkem768x25519-sha256 in SSHPQCKex, got %v", res10.SSHPQCKex)
	}

	// Case 3: Relative symlink escaping --host-root MUST be rejected
	outside := t.TempDir()
	mustWrite(outside, "secret.config", "Groups = X25519MLKEM768\n")
	rootEsc := t.TempDir()
	mustWrite(rootEsc, "etc/crypto-policies/state/current", "DEFAULT\n")
	if err := os.MkdirAll(filepath.Join(rootEsc, "etc/crypto-policies/back-ends"), 0o755); err != nil {
		t.Fatal(err)
	}
	relEscape, err := filepath.Rel(filepath.Join(rootEsc, "etc/crypto-policies/back-ends"), filepath.Join(outside, "secret.config"))
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(relEscape, filepath.Join(rootEsc, "etc/crypto-policies/back-ends/opensslcnf.config"))
	resEsc := InspectSystemCryptoPolicy(rootEsc)
	if resEsc == nil || resEsc.OpenSSLTLSState == "pqc_enabled" {
		t.Fatalf("escaping relative symlink MUST NOT be read: %+v", resEsc)
	}

	// Case 4 (Codex P1-2): Ubuntu crypto-config profile-entry symlink escaping --host-root MUST be rejected
	rootUb := t.TempDir()
	mustWrite(rootUb, "usr/share/crypto-config/profiles/default/metadata.json", `{"name":"default"}`)
	if err := os.MkdirAll(filepath.Join(rootUb, "usr/share/crypto-config/profiles/default/openssl.conf.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(rootUb, "var/lib/crypto-config/profiles"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink("/usr/share/crypto-config/profiles/default", filepath.Join(rootUb, "var/lib/crypto-config/profiles/current"))
	relUbEsc, err := filepath.Rel(filepath.Join(rootUb, "usr/share/crypto-config/profiles/default/openssl.conf.d"), filepath.Join(outside, "secret.config"))
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(relUbEsc, filepath.Join(rootUb, "usr/share/crypto-config/profiles/default/openssl.conf.d/escape.conf"))
	resUb := InspectSystemCryptoPolicy(rootUb)
	if resUb == nil || resUb.Framework != "crypto-config" {
		t.Fatalf("expected Ubuntu crypto-config profile to be detected, got %+v", resUb)
	}
	if resUb.OpenSSLTLSState == "pqc_enabled" {
		t.Fatalf("Ubuntu crypto-config escaping profile entry symlink MUST NOT be read: %+v", resUb)
	}
}

func TestExtractEmbeddedLibVersionAndCgroupUnit(t *testing.T) {
	cases := []struct {
		name    string
		kind    string
		payload []byte
		wantFam string
		wantVer string
	}{
		{"OpenSSL 3.5.9", "libcrypto", []byte("...OpenSSL 3.5.9 29 Sep 2026..."), "openssl", "3.5.9"},
		{"OpenSSL 3.0.15", "libssl", []byte("bin\x00OpenSSL 3.0.15 3 Sep 2024\x00"), "openssl", "3.0.15"},
		{"GnuTLS 3.8.13", "libgnutls", []byte("hdr\x00GnuTLS 3.8.13\x00"), "gnutls", "3.8.13"},
		{"NSS 3.130", "libnss", []byte("foo\x00Version: NSS 3.130\x00"), "nss", "3.130"},
		{"AWS-LC", "libcrypto", []byte("xxxAWS-LC 1.48.0yyy"), "aws-lc", "1.48.0"},
		{"BoringSSL", "libssl", []byte("xxxBoringSSLxxx"), "boringssl", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fam, ver := ExtractEmbeddedLibVersion(bytes.NewReader(tc.payload), tc.kind)
			if fam != tc.wantFam || ver != tc.wantVer {
				t.Fatalf("got (%q, %q), want (%q, %q)", fam, ver, tc.wantFam, tc.wantVer)
			}
		})
	}

	cg := "0::/system.slice/nginx.service\n"
	if got := ParseCgroupSystemdUnit(cg); got != "nginx.service" {
		t.Fatalf("ParseCgroupSystemdUnit got %q, want nginx.service", got)
	}
	cg2 := "0::/system.slice/system-postgresql.slice/postgresql@18-main.service\n"
	if got := ParseCgroupSystemdUnit(cg2); got != "postgresql@18-main.service" {
		t.Fatalf("ParseCgroupSystemdUnit got %q, want postgresql@18-main.service", got)
	}

	// Codex P2-5: Verify openNonBlockRegularMatching rejects mismatched device:inode
	tmp := filepath.Join(t.TempDir(), "libssl.so.3")
	if err := os.WriteFile(tmp, []byte("OpenSSL 3.5.9 29 Sep 2026"), 0o644); err != nil {
		t.Fatal(err)
	}
	if f := openNonBlockRegularMatching(tmp, "ff:ff:999999999"); f != nil {
		_ = f.Close()
		t.Fatal("openNonBlockRegularMatching must reject mismatched device:inode")
	}
}
