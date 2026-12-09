package container

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func buildLayerTarGz(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	for name, data := range files {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o644,
			Size: int64(len(data)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	if _, err := gw.Write(tarBuf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return gzBuf.Bytes()
}

func TestScanImageTarDockerSaveLayersAndWhiteout(t *testing.T) {
	dir := t.TempDir()
	tarPath := filepath.Join(dir, "app-image.tar")

	// Layer 1: Debian 12 + OpenSSL 3.0.15 + legacy Nginx ssl_ecdh_curve
	layer1 := buildLayerTarGz(t, map[string][]byte{
		"etc/os-release":            []byte("PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\n"),
		"usr/lib/libcrypto.so.3":    []byte("\x7fELF...OpenSSL 3.0.15 3 Sep 2024..."),
		"etc/nginx/conf.d/tls.conf": []byte("ssl_ecdh_curve X25519:secp384r1;\n"),
	})
	// Layer 2: Whiteout removes legacy tls.conf and upgrades os-release + OpenSSL 3.5.0
	layer2 := buildLayerTarGz(t, map[string][]byte{
		"etc/nginx/conf.d/.wh.tls.conf": []byte{},
		"etc/os-release":                []byte("PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\nVERSION_ID=\"13\"\n"),
		"usr/lib/libcrypto.so.3":        []byte("\x7fELF...OpenSSL 3.5.0 8 Apr 2025..."),
	})

	manifestBytes, _ := json.Marshal([]dockerManifestEntry{
		{
			RepoTags: []string{"myorg/web:trixie-test"},
			Layers:   []string{"layer1.tar.gz", "layer2.tar.gz"},
		},
	})

	var outer bytes.Buffer
	tw := tar.NewWriter(&outer)
	for name, data := range map[string][]byte{
		"manifest.json": manifestBytes,
		"layer1.tar.gz": layer1,
		"layer2.tar.gz": layer2,
	} {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data))})
		_, _ = tw.Write(data)
	}
	_ = tw.Close()

	if err := os.WriteFile(tarPath, outer.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := ScanImageTar(tarPath, "", false, "1.7")
	if err != nil {
		t.Fatalf("ScanImageTar failed: %v", err)
	}
	if rep.Hostname != "container:myorg/web:trixie-test" {
		t.Fatalf("unexpected hostname: %s", rep.Hostname)
	}
	if rep.OS != "Debian GNU/Linux 13 (trixie)" {
		t.Fatalf("expected layer 2 OS override (Debian 13), got: %s", rep.OS)
	}
	if rep.Coverage.Capable != 1 || rep.Coverage.ClassicalOnly != 0 {
		t.Fatalf("expected whiteout to remove legacy tls.conf and layer2 OpenSSL 3.5.0 capable=1, got coverage=%+v findings=%+v", rep.Coverage, rep.Findings)
	}
}

func TestScanImageTarRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	realTar := filepath.Join(dir, "real.tar")
	_ = os.WriteFile(realTar, []byte("not-a-tar"), 0o600)
	linkTar := filepath.Join(dir, "link.tar")
	if err := os.Symlink(realTar, linkTar); err != nil {
		t.Fatal(err)
	}
	if _, err := ScanImageTar(linkTar, "", false, "1.7"); err == nil {
		t.Fatal("expected symlink tar path to be rejected")
	}
}
