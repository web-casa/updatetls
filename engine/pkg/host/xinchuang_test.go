package host

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseProcCrypto_GMTAlgorithmsAndStrictHWAccel(t *testing.T) {
	sample := `
name         : sm4
driver       : sm4-ce
module       : sm4_ce
priority     : 300
refcnt       : 1
selftest     : passed
internal     : no
type         : cipher

name         : cbc(sm4)
driver       : cbc-sm4-ce
selftest     : passed
internal     : no

name         : sm4
driver       : sm4-service-generic
selftest     : passed
internal     : no

name         : sm3
driver       : sm3-ce
selftest     : passed
internal     : no

name         : sm2
driver       : sm2-generic
selftest     : passed
internal     : no

name         : zuc
driver       : zuc-generic
selftest     : unknown
internal     : no
`
	obs := ParseProcCrypto(sample, "host_root_bind")
	if obs.GMKernelStatus != "available" {
		t.Fatalf("expected GMKernelStatus=available, got %q", obs.GMKernelStatus)
	}
	if len(obs.SM2Drivers) != 1 || obs.SM2Drivers[0] != "sm2-generic" {
		t.Fatalf("unexpected SM2Drivers: %v", obs.SM2Drivers)
	}
	if len(obs.SM3Drivers) != 1 || obs.SM3Drivers[0] != "sm3-ce" {
		t.Fatalf("unexpected SM3Drivers: %v", obs.SM3Drivers)
	}
	if len(obs.SM4Drivers) != 3 {
		t.Fatalf("unexpected SM4Drivers: %v", obs.SM4Drivers)
	}
	// sm4-service-generic contains substring "ce" in "service" and MUST NOT be classified as HW accel (Codex P1-9)
	for _, hw := range obs.SM4HWAccel {
		if hw == "sm4-service-generic" {
			t.Fatalf("generic driver sm4-service-generic was falsely classified as HW accel: %v", obs.SM4HWAccel)
		}
	}
	if len(obs.SM4HWAccel) != 2 {
		t.Fatalf("expected exactly 2 HW accel drivers (sm4-ce, cbc-sm4-ce), got %v", obs.SM4HWAccel)
	}
	if len(obs.ZUCDrivers) != 0 || obs.SelftestUnknown != 1 {
		t.Fatalf("expected zuc selftest=unknown excluded and counted, got zuc=%v unknown=%d", obs.ZUCDrivers, obs.SelftestUnknown)
	}
}

func TestExtractEmbeddedLibVersion_GlobalPrecedenceAcrossChunks(t *testing.T) {
	// Put an OpenSSL 3.0.3 banner in chunk 1, then >300 KiB of padding, then Tongsuo 8.5.0 in chunk 2.
	// Codex P1-10: Tongsuo MUST win over earlier OpenSSL compatibility banner!
	var buf bytes.Buffer
	buf.WriteString("OpenSSL 3.0.3 3 May 2022")
	buf.Write(bytes.Repeat([]byte{'X'}, 300*1024))
	buf.WriteString("Tongsuo 8.5.0 2026-01-01")

	fam, ver := ExtractEmbeddedLibVersion(&buf, "libssl")
	if fam != "tongsuo" || ver != "8.5.0" {
		t.Fatalf("expected global precedence tongsuo 8.5.0 across chunks, got fam=%q ver=%q", fam, ver)
	}

	// GmSSL and openHiTLS detection
	fam2, ver2 := ExtractEmbeddedLibVersion(strings.NewReader("header GmSSL 3.1.1 footer"), "libgmssl")
	if fam2 != "gmssl" || ver2 != "3.1.1" {
		t.Fatalf("expected gmssl 3.1.1, got %q %q", fam2, ver2)
	}
	fam3, ver3 := ExtractEmbeddedLibVersion(strings.NewReader("header openHiTLS 0.2.0 footer"), "libhitls")
	if fam3 != "openhitls" || ver3 != "0.2.0" {
		t.Fatalf("expected openhitls 0.2.0, got %q %q", fam3, ver3)
	}
}

func TestParseCPUInfoXinchuang(t *testing.T) {
	cases := []struct {
		name       string
		arch       string
		text       string
		wantVendor string
		wantFlags  int
	}{
		{
			name:       "kunpeng",
			arch:       "arm64",
			text:       "CPU implementer : 0x48\nFeatures : fp asimd aes pmull sha1 sha2 sm3 sm4\n",
			wantVendor: "Kunpeng",
			wantFlags:  2,
		},
		{
			name:       "hygon",
			arch:       "amd64",
			text:       "vendor_id : HygonGenuine\nmodel name : Hygon C86 7390 32-core Processor\nflags : aes avx2\n",
			wantVendor: "Hygon",
			wantFlags:  0,
		},
		{
			name:       "phytium",
			arch:       "arm64",
			text:       "CPU implementer : 0x70\nFeatures : fp asimd sm4\n",
			wantVendor: "Phytium",
			wantFlags:  1,
		},
		{
			name:       "loongson",
			arch:       "loong64",
			text:       "system type : generic-loongson-machine\nmodel name : Loongson-3C5000\n",
			wantVendor: "Loongson",
			wantFlags:  0,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, _, flags := ParseCPUInfoXinchuang(tc.text, tc.arch)
			if !strings.Contains(v, tc.wantVendor) {
				t.Fatalf("got vendor=%q, want substring %q", v, tc.wantVendor)
			}
			if len(flags) != tc.wantFlags {
				t.Fatalf("got gm flags=%v, want count %d", flags, tc.wantFlags)
			}
		})
	}
}

func TestInspectXinchuangHost_ConfinedSysfsAndSymlinkEscapeRejection(t *testing.T) {
	root := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("proc/cpuinfo", "CPU implementer : 0x48\nFeatures : fp asimd sm3 sm4\n")
	mustWrite("etc/pkcs11/modules/sansec.module", "# comment\nmodule: /opt/vendor/secret/libswsds_p11.so\n")
	mustWrite("usr/lib64/libswsds.so.2", "")
	mustWrite("usr/lib64/libtongsuo.so.3", "")

	// Legitimate sysfs PCI symlink under sys/devices/
	mustWrite("sys/devices/pci0000:00/0000:00:01.0/vendor", "0x19e5\n")
	mustWrite("sys/devices/pci0000:00/0000:00:01.0/device", "0xa255\n")
	mustWrite("sys/devices/pci0000:00/0000:00:01.0/class", "0x108000\n")
	if err := os.MkdirAll(filepath.Join(root, "sys/bus/pci/devices"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../../devices/pci0000:00/0000:00:01.0", filepath.Join(root, "sys/bus/pci/devices/0000:00:01.0")); err != nil {
		t.Fatal(err)
	}

	// Hostile escaping PCI symlinks MUST be rejected (Codex P1-8 & P1-4)
	mustWrite("etc/fake-pci/vendor", "0x1d94\n")
	mustWrite("etc/fake-pci/device", "0x1456\n")
	mustWrite("etc/fake-pci/class", "0x108000\n")
	_ = os.Symlink("../../../../etc/fake-pci", filepath.Join(root, "sys/bus/pci/devices/0000:00:02.0"))
	_ = os.Symlink("/etc/fake-pci", filepath.Join(root, "sys/bus/pci/devices/0000:00:03.0"))
	// Sub-component symlink inside sys/devices pointing outside sys/devices MUST also be rejected (Codex P1-4)
	if err := os.MkdirAll(filepath.Join(root, "sys/devices/pci0000:00/0000:00:04.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink("../../../../etc/fake-pci/vendor", filepath.Join(root, "sys/devices/pci0000:00/0000:00:04.0/vendor"))
	_ = os.Symlink("../../../../etc/fake-pci/device", filepath.Join(root, "sys/devices/pci0000:00/0000:00:04.0/device"))
	_ = os.Symlink("../../../../etc/fake-pci/class", filepath.Join(root, "sys/devices/pci0000:00/0000:00:04.0/class"))
	_ = os.Symlink("../../../devices/pci0000:00/0000:00:04.0", filepath.Join(root, "sys/bus/pci/devices/0000:00:04.0"))

	obs := InspectXinchuangHost(root)
	if obs.Provenance != "host_root" {
		t.Fatalf("expected provenance=host_root, got %q", obs.Provenance)
	}
	if !strings.Contains(obs.CPUVendor, "Kunpeng") || len(obs.CPUFlagsGM) != 2 {
		t.Fatalf("unexpected CPU info: %+v", obs)
	}
	if len(obs.PKCS11Modules) != 1 || obs.PKCS11Modules[0] != "sansec.module:libswsds_p11.so" {
		t.Fatalf("expected basename-only PKCS#11 module entry, got %v", obs.PKCS11Modules)
	}
	if len(obs.SDFMiddleware) != 2 {
		t.Fatalf("expected 2 SDF/GM middleware files, got %v", obs.SDFMiddleware)
	}
	if len(obs.PCIAccelerators) != 1 || !strings.Contains(obs.PCIAccelerators[0], "HiSilicon SEC") {
		t.Fatalf("expected exactly 1 legitimate PCI accelerator and 0 escaped ones, got %v", obs.PCIAccelerators)
	}
}
