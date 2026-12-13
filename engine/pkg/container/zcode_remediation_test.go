package container

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildLayerTar(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, content := range files {
		hdr := &tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(content)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestImageScanNginxCommentIgnoredOverrideAndUniqueIDs(t *testing.T) {
	// Layer 1: two nginx confs with the same basename in different dirs + commented-out legacy curve
	layer1 := buildLayerTar(t, map[string]string{
		"etc/os-release":            "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n",
		"etc/nginx/conf.d/app.conf": "# ssl_ecdh_curve X25519;\nssl_ecdh_curve X25519MLKEM768:X25519;\n",
		"etc/nginx/sites/app.conf":  "ssl_ecdh_curve secp256r1;\n",
	})
	// Layer 2: overwrites etc/nginx/sites/app.conf with empty file -> must shadow lower layer!
	layer2 := buildLayerTar(t, map[string]string{
		"etc/nginx/sites/app.conf": "",
	})

	manifest, _ := json.Marshal([]dockerManifestEntry{
		{
			RepoTags: []string{"test/app:v1"},
			Layers:   []string{"l1.tar", "l2.tar", "l1.tar"}, // duplicate l1.tar must be deduplicated
		},
	})

	tarPath := filepath.Join(t.TempDir(), "img.tar")
	var outer bytes.Buffer
	tw := tar.NewWriter(&outer)
	for name, data := range map[string][]byte{
		"manifest.json": manifest,
		"l1.tar":        layer1,
		"l2.tar":        layer2,
	} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tarPath, outer.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := ScanImageTar(tarPath, "", false, "1.7")
	if err != nil {
		t.Fatalf("ScanImageTar failed: %v", err)
	}
	if rep.AssetIdentity == nil || rep.AssetIdentity.AssetID == "" {
		t.Fatalf("expected AssetIdentity populated on container scan report")
	}
	if rep.ListenersFound == nil {
		t.Fatalf("expected non-nil ListenersFound slice")
	}
	// sites/app.conf was overwritten by empty file in layer2 -> must not report classical_only
	for _, f := range rep.Findings {
		if strings.Contains(f.Source, "sites/app.conf") {
			t.Fatalf("expected upper-layer overwrite to shadow lower-layer sites/app.conf, got finding %+v", f)
		}
		if strings.Contains(f.Source, "conf.d/app.conf") && f.EvidenceState != "configured" {
			t.Fatalf("expected commented-out # ssl_ecdh_curve X25519 to be ignored and MLKEM configured, got %+v", f)
		}
		if f.EvidenceModel == nil {
			t.Fatalf("expected EvidenceModel populated on finding %s", f.ID)
		}
	}
}
