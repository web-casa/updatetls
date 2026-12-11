package report

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestParseArtifactFormats(t *testing.T) {
	cases := []struct {
		raw     string
		want    []string
		wantErr bool
	}{
		{"", artifactFilenames, false},
		{"all", artifactFilenames, false},
		{"html,cdx", []string{"cbom.cyclonedx.json", "report.html"}, false},
		{"json,html,cdx", []string{"report.json", "cbom.cyclonedx.json", "report.html"}, false},
		{"markdown,sarif,cbom", []string{"cbom.cyclonedx.json", "report.sarif.json", "report.md"}, false},
		{"html,all", artifactFilenames, false},
		{"all,xml", nil, true},
		{"html,xml", nil, true},
		{" , , ", nil, true},
	}

	for _, tc := range cases {
		got, err := ParseArtifactFormats(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("ParseArtifactFormats(%q) expected error, got %v", tc.raw, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("ParseArtifactFormats(%q) unexpected error: %v", tc.raw, err)
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("ParseArtifactFormats(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestWriteOfflineArtifactsSelectiveFormats(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "selective-out")
	rep := &HostAuditReport{
		Schema:       AuditSchemaVersion,
		ProbeVersion: "2.16.0",
		Hostname:     "test-host",
		OS:           "Debian 13",
		Arch:         "amd64",
		Findings:     []AuditFinding{},
	}

	err := WriteOfflineArtifacts(rep, WriteOptions{
		OutDir:    outDir,
		Overwrite: false,
		Formats:   []string{"html", "cdx"},
	})
	if err != nil {
		t.Fatalf("WriteOfflineArtifacts selective failed: %v", err)
	}

	for _, mustExist := range []string{"report.html", "cbom.cyclonedx.json"} {
		st, err := os.Stat(filepath.Join(outDir, mustExist))
		if err != nil {
			t.Fatalf("expected %s to exist: %v", mustExist, err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 permissions on %s, got %04o", mustExist, st.Mode().Perm())
		}
	}

	for _, mustNotExist := range []string{"report.json", "report.md", "report.sarif.json"} {
		if _, err := os.Stat(filepath.Join(outDir, mustNotExist)); !os.IsNotExist(err) {
			t.Fatalf("expected %s NOT to exist when --format html,cdx is set", mustNotExist)
		}
	}

	// Writing a disjoint format ("json") without --overwrite must succeed because report.json does not exist yet.
	if err := WriteOfflineArtifacts(rep, WriteOptions{
		OutDir:    outDir,
		Overwrite: false,
		Formats:   []string{"json"},
	}); err != nil {
		t.Fatalf("expected disjoint format write to succeed without --overwrite, got: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "report.json")); err != nil {
		t.Fatalf("expected report.json to exist after second write: %v", err)
	}
}
