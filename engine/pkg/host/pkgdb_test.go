package host

import (
	"strings"
	"testing"
)

func TestParseDpkgStatusAndApkInstalled(t *testing.T) {
	dpkgSample := `Package: libssl3t64
Status: install ok installed
Version: 3.5.5-1

Package: openssh-server
Status: install ok installed
Version: 1:10.0p2-7

Package: old-removed
Status: deinstall ok config-files
Version: 1.0

Package: openssl
Status: deinstall ok config-files
Version: 1.1.1w

Package: postgresql-18
Status: install ok installed
Version: 18.1-1

Package: postgresql-18-jit
Status: install ok installed
Version: 18.1-1

Package: postgresql-client-18
Status: install ok installed
Version: 18.1-1
`
	pkgs := ParseDpkgStatus(strings.NewReader(dpkgSample), "/var/lib/dpkg/status")
	if len(pkgs) != 3 {
		t.Fatalf("expected 3 installed crypto pkgs (skipping deinstall & postgresql-18-jit/client), got %+v", pkgs)
	}
	if pkgs[0].Name != "libssl3t64" || pkgs[1].Name != "openssh-server" || pkgs[2].Name != "postgresql-18" {
		t.Fatalf("unexpected dpkg parse order/names: %+v", pkgs)
	}
	maj, min, ok := ExtractLeadingSemver(pkgs[1].Version)
	if !ok || maj != 10 || min != 0 {
		t.Fatalf("expected epoch-stripped 10.0, got %d.%d (%v)", maj, min, ok)
	}

	apkSample := `C:Q1abc
P:libcrypto3
V:3.5.0-r0

P:busybox
V:1.36.1-r0

P:curl
V:8.13.0-r0

P:nginx
V:1.28.0-r0
`
	apkPkgs := ParseApkInstalled(strings.NewReader(apkSample), "/lib/apk/db/installed")
	if len(apkPkgs) != 3 || apkPkgs[0].Name != "curl" || apkPkgs[1].Name != "libcrypto3" || apkPkgs[2].Name != "nginx" {
		t.Fatalf("unexpected apk parse result: %+v", apkPkgs)
	}

	rpmOut := "openssl-libs\t3.5.9-1.el10\nopenssh-server\t9.9p1-5.el10\nbash\t5.2-1.el10\n"
	rpmPkgs := ParseRPMQueryOutput(rpmOut)
	if len(rpmPkgs) != 2 || rpmPkgs[0].Name != "openssh-server" || rpmPkgs[1].Name != "openssl-libs" {
		t.Fatalf("unexpected rpm parse result: %+v", rpmPkgs)
	}

	// Verify ABI-isolated third-party PQC packages (haproxy-awslc, CodeIT openssl-quic-libs/libssl-quic*, GetPageSpeed openssl35)
	isolatedRPM := "openssl35-libs\t3.5.6-1.el8\nopenssl-quic-libs\t4.0.4-1.codeit.el8\nhaproxy-awslc\t3.2.8-1.el9\n"
	isoRPMPkgs := ParseRPMQueryOutput(isolatedRPM)
	if len(isoRPMPkgs) != 3 {
		t.Fatalf("expected 3 isolated RPM crypto pkgs, got %+v", isoRPMPkgs)
	}

	isolatedDpkg := `Package: libssl-quic81.4
Status: install ok installed
Version: 4.0.4-1~codeit+bookworm1

Package: libssl-quic81.4-dev
Status: install ok installed
Version: 4.0.4-1~codeit+bookworm1

Package: haproxy-awslc
Status: install ok installed
Version: 3.2.8-1~noble1
`
	isoDebPkgs := ParseDpkgStatus(strings.NewReader(isolatedDpkg), "/var/lib/dpkg/status")
	if len(isoDebPkgs) != 2 || isoDebPkgs[0].Name != "haproxy-awslc" || isoDebPkgs[1].Name != "libssl-quic81.4" {
		t.Fatalf("expected haproxy-awslc and libssl-quic81.4 (skipping -dev), got %+v", isoDebPkgs)
	}
}
