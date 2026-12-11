package host

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClassifyWindowsVersionMatrix(t *testing.T) {
	cases := []struct {
		name     string
		raw      WindowsRegistryVersion
		wantID   string
		wantTLS  bool
		wantPQC  string
		wantEOL  bool
	}{
		{
			name:    "Windows Server 2012 R2 (EOL, unsupported)",
			raw:     WindowsRegistryVersion{ProductName: "Windows Server 2012 R2 Standard", CurrentBuild: "9600", InstallationType: "Server"},
			wantID:  "windows-legacy-eol",
			wantTLS: false,
			wantPQC: "unsupported",
			wantEOL: true,
		},
		{
			name:    "Windows Server 2016",
			raw:     WindowsRegistryVersion{ProductName: "Windows Server 2016 Standard", CurrentBuild: "14393", UBR: 7428, HasUBR: true, InstallationType: "Server"},
			wantID:  "windows-server-2016",
			wantTLS: false,
			wantPQC: "unsupported",
			wantEOL: true,
		},
		{
			name:    "Windows Server 2019",
			raw:     WindowsRegistryVersion{ProductName: "Windows Server 2019 Datacenter", CurrentBuild: "17763", UBR: 6532, HasUBR: true, InstallationType: "Server"},
			wantID:  "windows-server-2019",
			wantTLS: false,
			wantPQC: "unsupported",
		},
		{
			name:    "Windows 10 22H2",
			raw:     WindowsRegistryVersion{ProductName: "Windows 10 Pro", CurrentBuild: "19045", DisplayVersion: "22H2", InstallationType: "Client"},
			wantID:  "windows-10",
			wantTLS: false,
			wantPQC: "unsupported",
			wantEOL: true,
		},
		{
			name:    "Windows Server 2022",
			raw:     WindowsRegistryVersion{ProductName: "Windows Server 2022 Standard", CurrentBuild: "20348", UBR: 2849, HasUBR: true, InstallationType: "Server"},
			wantID:  "windows-server-2022",
			wantTLS: true,
			wantPQC: "unsupported",
		},
		{
			name:    "Windows 11 23H2 with legacy ProductName Windows 10 Pro",
			raw:     WindowsRegistryVersion{ProductName: "Windows 10 Pro", CurrentBuild: "22631", DisplayVersion: "23H2", InstallationType: "Client"},
			wantID:  "windows-11",
			wantTLS: true,
			wantPQC: "unsupported",
		},
		{
			name:    "Windows Server 2025 RTM (UBR below known PQC threshold -> unknown, not supported)",
			raw:     WindowsRegistryVersion{ProductName: "Windows Server 2025 Standard", CurrentBuild: "26100", UBR: 1742, HasUBR: true, InstallationType: "Server"},
			wantID:  "windows-server-2025",
			wantTLS: true,
			wantPQC: "unknown",
		},
		{
			name:    "Windows Server 2025 with PQC cumulative update UBR",
			raw:     WindowsRegistryVersion{ProductName: "Windows Server 2025 Datacenter", CurrentBuild: "26100", UBR: 33158, HasUBR: true, InstallationType: "Server"},
			wantID:  "windows-server-2025",
			wantTLS: true,
			wantPQC: "supported",
		},
		{
			name:    "Windows 11 24H2 client",
			raw:     WindowsRegistryVersion{ProductName: "Windows 10 Enterprise", CurrentBuild: "26100", UBR: 4000, HasUBR: true, DisplayVersion: "24H2", InstallationType: "Client"},
			wantID:  "windows-11-24h2",
			wantTLS: true,
			wantPQC: "unknown",
		},
		{
			name:    "Unmapped future Windows build does not extrapolate to Server 2025",
			raw:     WindowsRegistryVersion{ProductName: "Windows Server Future", CurrentBuild: "29999", InstallationType: "Server"},
			wantID:  "windows-unknown",
			wantTLS: true,
			wantPQC: "unknown",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyWindowsVersion(tc.raw)
			if got.NormalizedID != tc.wantID {
				t.Fatalf("NormalizedID = %q, want %q", got.NormalizedID, tc.wantID)
			}
			if got.SupportsTLS13 != tc.wantTLS {
				t.Fatalf("SupportsTLS13 = %v, want %v", got.SupportsTLS13, tc.wantTLS)
			}
			if got.SchannelPQCCapability != tc.wantPQC {
				t.Fatalf("SchannelPQCCapability = %q, want %q", got.SchannelPQCCapability, tc.wantPQC)
			}
			if tc.wantEOL && got.EOLWarning == "" {
				t.Fatalf("expected non-empty EOLWarning")
			}
		})
	}
}

func TestEvaluateWindowsSchannelStates(t *testing.T) {
	srv2025Patched := ClassifyWindowsVersion(WindowsRegistryVersion{
		ProductName:      "Windows Server 2025 Standard",
		CurrentBuild:     "26100",
		UBR:              33158,
		HasUBR:           true,
		InstallationType: "Server",
	})

	t.Run("Server 2025 default (no EccCurves configured) => capable + disabled", func(t *testing.T) {
		res := EvaluateWindowsSchannel(WindowsSchannelSnapshot{OS: srv2025Patched})
		if res.EvidenceState != "capable" || res.ActivationStatus != "disabled" {
			t.Fatalf("got state=%s activation=%s, want capable/disabled", res.EvidenceState, res.ActivationStatus)
		}
	})

	t.Run("Server 2025 with GPO X25519_MLKEM768 => configured + enabled (GPO overrides local)", func(t *testing.T) {
		res := EvaluateWindowsSchannel(WindowsSchannelSnapshot{
			OS: srv2025Patched,
			PolicyCurves: CurveListSnapshot{
				Source:  "gpo",
				Present: true,
				RawType: "REG_MULTI_SZ",
				Curves:  []string{"X25519_MLKEM768", "X25519", "nistP256"},
			},
			LocalCurves: CurveListSnapshot{
				Source:  "local",
				Present: true,
				RawType: "REG_MULTI_SZ",
				Curves:  []string{"nistP256"},
			},
		})
		if res.EvidenceState != "configured" || res.CurveSource != "gpo" {
			t.Fatalf("got state=%s source=%s, want configured/gpo", res.EvidenceState, res.CurveSource)
		}
		if len(res.HybridPQCCurves) != 1 || res.HybridPQCCurves[0] != "X25519MLKEM768" {
			t.Fatalf("unexpected HybridPQCCurves: %v", res.HybridPQCCurves)
		}
	})

	t.Run("Server 2025 with TLS 1.3 explicitly disabled blocks PQC even if curve configured", func(t *testing.T) {
		res := EvaluateWindowsSchannel(WindowsSchannelSnapshot{
			OS:                 srv2025Patched,
			TLS13ServerEnabled: RegistryDWordState{State: "value", Value: 0},
			LocalCurves: CurveListSnapshot{
				Source:  "local",
				Present: true,
				RawType: "REG_MULTI_SZ",
				Curves:  []string{"X25519_MLKEM768"},
			},
		})
		if res.EvidenceState != "classical_only" || res.TLS13Effective != "explicitly_disabled" {
			t.Fatalf("got state=%s tls13=%s, want classical_only/explicitly_disabled", res.EvidenceState, res.TLS13Effective)
		}
	})

	t.Run("Malformed EccCurves type reports unknown/invalid instead of silently passing", func(t *testing.T) {
		curves, parseErr := ParseEccCurveRaw("REG_DWORD", nil, "")
		if parseErr == "" || len(curves) != 0 {
			t.Fatalf("expected parse error for REG_DWORD, got curves=%v err=%q", curves, parseErr)
		}
		res := EvaluateWindowsSchannel(WindowsSchannelSnapshot{
			OS: srv2025Patched,
			PolicyCurves: CurveListSnapshot{
				Source:     "gpo",
				Present:    true,
				RawType:    "REG_DWORD",
				ParseError: parseErr,
			},
		})
		if res.EvidenceState != "unknown" || res.CurveSource != "invalid" {
			t.Fatalf("got state=%s source=%s, want unknown/invalid", res.EvidenceState, res.CurveSource)
		}
	})

	t.Run("REG_SZ comma-separated EccCurves is parsed cleanly", func(t *testing.T) {
		curves, parseErr := ParseEccCurveRaw("REG_SZ", nil, "X25519_MLKEM768, secp384r1_mlkem1024; MLKEM1024")
		if parseErr != "" || len(curves) != 3 {
			t.Fatalf("got curves=%v err=%q", curves, parseErr)
		}
	})
}

func TestScanPEBinarySafetyAndCorruptHandling(t *testing.T) {
	if IsSafeLocalPEPath(`\\evil-server\share\app.exe`) {
		t.Fatal("UNC path must be rejected")
	}
	if IsSafeLocalPEPath(`\\.\PhysicalDrive0`) {
		t.Fatal("Windows device path must be rejected")
	}

	tmp := t.TempDir()
	corrupt := filepath.Join(tmp, "corrupt.exe")
	if err := os.WriteFile(corrupt, []byte("MZnot-a-valid-pe-header-at-all"), 0o600); err != nil {
		t.Fatal(err)
	}
	budget := &PEBudget{}
	res := ScanPEBinary(corrupt, budget)
	if res.StaticError != "invalid_pe" {
		t.Fatalf("expected invalid_pe on corrupt file, got %q", res.StaticError)
	}

	// Symlink must be rejected
	link := filepath.Join(tmp, "link.exe")
	if err := os.Symlink(corrupt, link); err == nil {
		resLink := ScanPEBinary(link, budget)
		if !strings.Contains(resLink.StaticError, "symlink") {
			t.Fatalf("expected symlink rejection, got %q", resLink.StaticError)
		}
	}
}
