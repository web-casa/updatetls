package probe

import (
	"strings"
	"testing"

	"github.com/updatetls/updatetls/engine/pkg/host"
	"github.com/updatetls/updatetls/engine/pkg/report"
)

func TestBuildWindowsSchannelFindingAndRedactionCanary(t *testing.T) {
	srv2025 := host.ClassifyWindowsVersion(host.WindowsRegistryVersion{
		ProductName:      "Windows Server 2025 Standard",
		CurrentBuild:     "26100",
		UBR:              33158,
		HasUBR:           true,
		InstallationType: "Server",
	})
	f := buildWindowsSchannelFinding(host.WindowsSchannelSnapshot{
		OS: srv2025,
		PolicyCurves: host.CurveListSnapshot{
			Source:  "gpo",
			Present: true,
			RawType: "REG_MULTI_SZ",
			Curves:  []string{"X25519_MLKEM768", "X25519"},
		},
	})
	if f.ID != "win-schannel-pqc" || f.EvidenceState != "configured" {
		t.Fatalf("unexpected finding: id=%s state=%s", f.ID, f.EvidenceState)
	}
	if f.EvidenceModel == nil || f.EvidenceModel.Capability.Status != "supported" || f.EvidenceModel.Activation.Status != "enabled" {
		t.Fatalf("unexpected EvidenceModel: %+v", f.EvidenceModel)
	}

	// End-to-end Windows redaction canary: D:\Users\Alice, UNC share, and Windows SID must be scrubbed in full mode.
	rep := &HostAuditReport{
		Hostname: "WIN-CORP-01",
		Findings: []AuditFinding{
			{
				ID:             "proc-win-app",
				Name:           "App",
				Source:         `D:\Users\AliceAdmin\app.exe`,
				EvidenceDetail: `unc=\\filesrv01.corp.local\deploy\bin.exe sid=S-1-5-21-3623811015-3361044348-30300820-1013`,
			},
		},
	}
	report.ApplyRedaction(rep, "full", nil)
	gotSrc := rep.Findings[0].Source
	gotDet := rep.Findings[0].EvidenceDetail
	if strings.Contains(gotSrc, "AliceAdmin") {
		t.Fatalf("failed to redact non-C: Windows user path: %q", gotSrc)
	}
	if strings.Contains(gotDet, "filesrv01") || strings.Contains(gotDet, "3623811015") {
		t.Fatalf("failed to redact UNC or Windows SID: %q", gotDet)
	}
}
