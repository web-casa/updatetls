package host

import "testing"

func TestParseProcCrypto_ExactKeyBoundsSelftestAndInternalFilter(t *testing.T) {
	sample := `
name         : gcm(aes)
driver       : generic-gcm-aesni
selftest     : passed
internal     : no
min keysize  : 16
max keysize  : 32

name         : cbc(aes)
driver       : aes-broken-selftest
selftest     : failed
internal     : no
min keysize  : 16
max keysize  : 32

name         : aes
driver       : aes-internal-only
selftest     : passed
internal     : yes
min keysize  : 16
max keysize  : 32

name         : ctr(aes)
driver       : aes-128-only
selftest     : passed
internal     : no
min keysize  : 16
max keysize  : 16

name         : sha384
driver       : sha384-avx2
selftest     : passed
internal     : no

name         : sha512
driver       : sha512-arm64-ce
selftest     : passed
internal     : no
`
	obs := ParseProcCrypto(sample, "host_proc")
	if obs.AES256Status != "available" {
		t.Fatalf("expected AES256Status=available, got %+v", obs)
	}
	if len(obs.AES256Drivers) != 1 || obs.AES256Drivers[0] != "generic-gcm-aesni" {
		t.Fatalf("expected only generic-gcm-aesni (excluding failed/internal/128-only), got %v", obs.AES256Drivers)
	}
	if obs.FailedSelftest != 1 {
		t.Fatalf("expected FailedSelftest=1, got %d", obs.FailedSelftest)
	}
	if len(obs.SHA384Drivers) != 1 || obs.SHA384Drivers[0] != "sha384-avx2" {
		t.Fatalf("unexpected SHA384Drivers: %v", obs.SHA384Drivers)
	}
	if len(obs.SHA512Drivers) != 1 || obs.SHA512Drivers[0] != "sha512-arm64-ce" {
		t.Fatalf("unexpected SHA512Drivers: %v", obs.SHA512Drivers)
	}
}
