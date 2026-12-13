package host

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// buildMinimalELFWithRodata constructs a valid 64-bit little-endian ELF executable containing a .rodata section.
func buildMinimalELFWithRodata(rodata []byte) []byte {
	return buildMinimalELFWithSection(".rodata", rodata)
}

func buildMinimalELFWithSection(secName string, payload []byte) []byte {
	shstrtab := append([]byte("\x00.shstrtab\x00"), append([]byte(secName), 0)...)
	pad := func(b []byte) []byte {
		for len(b)%8 != 0 {
			b = append(b, 0)
		}
		return b
	}

	buf := make([]byte, 64)
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = 2 // ELFCLASS64
	buf[5] = 1 // ELFDATA2LSB
	buf[6] = 1 // EV_CURRENT
	binary.LittleEndian.PutUint16(buf[16:18], 2)  // ET_EXEC
	binary.LittleEndian.PutUint16(buf[18:20], 62) // EM_X86_64
	binary.LittleEndian.PutUint32(buf[20:24], 1)  // EV_CURRENT
	binary.LittleEndian.PutUint16(buf[52:54], 64) // e_ehsize
	binary.LittleEndian.PutUint16(buf[58:60], 64) // e_shentsize
	binary.LittleEndian.PutUint16(buf[60:62], 3)  // e_shnum
	binary.LittleEndian.PutUint16(buf[62:64], 1)  // e_shstrndx

	shstrOff := uint64(len(buf))
	buf = append(buf, shstrtab...)
	buf = pad(buf)

	roOff := uint64(len(buf))
	buf = append(buf, payload...)
	buf = pad(buf)

	shOff := uint64(len(buf))
	binary.LittleEndian.PutUint64(buf[40:48], shOff)

	sh := make([]byte, 3*64)
	s1 := sh[64:128]
	binary.LittleEndian.PutUint32(s1[0:4], 1)
	binary.LittleEndian.PutUint32(s1[4:8], 3) // SHT_STRTAB
	binary.LittleEndian.PutUint64(s1[24:32], shstrOff)
	binary.LittleEndian.PutUint64(s1[32:40], uint64(len(shstrtab)))

	s2 := sh[128:192]
	binary.LittleEndian.PutUint32(s2[0:4], 11)
	binary.LittleEndian.PutUint32(s2[4:8], 1) // SHT_PROGBITS
	binary.LittleEndian.PutUint64(s2[8:16], 2)
	binary.LittleEndian.PutUint64(s2[24:32], roOff)
	binary.LittleEndian.PutUint64(s2[32:40], uint64(len(payload)))

	buf = append(buf, sh...)
	return buf
}

func TestDetectStaticOpenSSLHintAndELFInspect(t *testing.T) {
	ro35 := []byte("nginx/1.30.9\x00built with OpenSSL 3.5.6 7 Apr 2026\x00SSL_CTX_new\x00TLS_AES_128_GCM_SHA256\x00X25519MLKEM768\x00")
	if got := detectStaticOpenSSLHint(ro35, nil, ""); got != "hint:openssl-static-with-mlkem:3.5.6 (static .rodata markers)" {
		t.Fatalf("expected static 3.5.6 hint, got %q", got)
	}

	// Regression for Pi P1-1: pre-3.5 static OpenSSL (3.0.15) that ALSO contains literal "X25519MLKEM768"
	// in help/config text MUST NOT be misclassified as with-mlkem!
	ro30WithMLKEMText := []byte("nginx/1.26.2\x00OpenSSL 3.0.15 3 Sep 2024\x00SSL_CTX_new\x00TLS_AES_128_GCM_SHA256\x00help: X25519MLKEM768 unsupported\x00")
	if got := detectStaticOpenSSLHint(ro30WithMLKEMText, nil, ""); got != "hint:openssl-static-pre35:3.0.15 (static .rodata markers)" {
		t.Fatalf("Pi P1-1 regression: OpenSSL 3.0.15 with X25519MLKEM768 text must remain pre35, got %q", got)
	}

	// Regression for Pi P2-4: Go binaries or binaries without C OpenSSL implementation markers must return empty
	if got := detectStaticOpenSSLHint(ro35, nil, "go1.27.5"); got != "" {
		t.Fatalf("expected empty static OpenSSL hint on Go binary, got %q", got)
	}
	docOnly := []byte("OpenSSL 3.5.6 7 Apr 2026\x00TLS_AES_128_GCM_SHA256\x00")
	if got := detectStaticOpenSSLHint(docOnly, nil, ""); got != "" {
		t.Fatalf("expected empty static OpenSSL hint without OpenSSL C implementation markers, got %q", got)
	}

	// Regression for Pi P2-3: mere mention of "AWS-LC" in help text without AWS-LC symbols must NOT suppress static OpenSSL
	ro35WithForkComment := []byte("OpenSSL 3.5.6 7 Apr 2026\x00OPENSSL_ia32cap\x00TLS_AES_128_GCM_SHA256\x00docs mention AWS-LC\x00")
	if got := detectStaticOpenSSLHint(ro35WithForkComment, nil, ""); got != "hint:openssl-static-with-mlkem:3.5.6 (static .rodata markers)" {
		t.Fatalf("expected fork doc mention not to suppress static OpenSSL, got %q", got)
	}

	// True BoringSSL binary (BoringSSL + SSL_CTX_new) MUST suppress static OpenSSL attribution
	roBoring := []byte("BoringSSL\x00OpenSSL 1.1.1 (compatible; BoringSSL) 10 Sep 2024\x00SSL_CTX_new\x00TLS_AES_128_GCM_SHA256\x00")
	if got := detectStaticOpenSSLHint(roBoring, nil, ""); got != "" {
		t.Fatalf("expected BoringSSL implementation to suppress OpenSSL hint, got %q", got)
	}

	// Dynamic libssl.so.1.1 in DT_NEEDED must NOT emit static OpenSSL hint
	if got := detectStaticOpenSSLHint(ro35, []string{"libssl.so.1.1", "libcrypto.so.1.1"}, ""); got != "" {
		t.Fatalf("expected empty static hint when libssl is dynamically linked, got %q", got)
	}

	// End-to-end InspectExecutable on real ELF binary file (both .rodata and .data.rel.ro fallback)
	for _, sec := range []string{".rodata", ".data.rel.ro"} {
		elfPath := filepath.Join(t.TempDir(), "nginx-static-"+sec)
		if err := os.WriteFile(elfPath, buildMinimalELFWithSection(sec, ro35), 0o755); err != nil {
			t.Fatal(err)
		}
		res, err := InspectExecutable(elfPath)
		if err != nil {
			t.Fatalf("InspectExecutable(%s) failed: %v", sec, err)
		}
		if len(res.CryptoHints) != 1 || res.CryptoHints[0] != "hint:openssl-static-with-mlkem:3.5.6 (static .rodata markers)" {
			t.Fatalf("unexpected ELF CryptoHints for %s: %+v", sec, res.CryptoHints)
		}
	}

	// Regression: Node.js 24 bundles official OpenSSL 3.5 (ossl_prov_ + OpenSSL 3.5.x banner)
	// and also carries incidental "BoringSSL" strings in embedded deps/comments. It MUST be
	// attributed as static OpenSSL 3.5 with ML-KEM, never misclassified as BoringSSL.
	roNode24 := []byte("node/24.11.0\x00ossl_prov_ctx_get0_libctx\x00OpenSSL 3.5.4 30 Sep 2025\x00SSL_CTX_new\x00TLS_AES_128_GCM_SHA256\x00X25519MLKEM768\x00BoringSSL\x00")
	nodeElfPath := filepath.Join(t.TempDir(), "node24")
	if err := os.WriteFile(nodeElfPath, buildMinimalELFWithRodata(roNode24), 0o755); err != nil {
		t.Fatal(err)
	}
	nodeRes, err := InspectExecutable(nodeElfPath)
	if err != nil {
		t.Fatalf("InspectExecutable(node24) failed: %v", err)
	}
	if len(nodeRes.CryptoHints) != 1 || nodeRes.CryptoHints[0] != "hint:openssl-static-with-mlkem:3.5.4 (static .rodata markers)" {
		t.Fatalf("Node.js 24 must be attributed to static OpenSSL 3.5.4, got %+v", nodeRes.CryptoHints)
	}

	// Verify genuine BoringSSL binary (without ossl_prov_) still produces BoringSSL hint
	boringElfPath := filepath.Join(t.TempDir(), "envoy-boringssl")
	if err := os.WriteFile(boringElfPath, buildMinimalELFWithRodata(roBoring), 0o755); err != nil {
		t.Fatal(err)
	}
	boringRes, err := InspectExecutable(boringElfPath)
	if err != nil {
		t.Fatalf("InspectExecutable(boringssl) failed: %v", err)
	}
	if len(boringRes.CryptoHints) != 1 || boringRes.CryptoHints[0] != "hint:boringssl-bundled (static .rodata markers)" {
		t.Fatalf("Genuine BoringSSL must remain hint:boringssl-bundled, got %+v", boringRes.CryptoHints)
	}
}
