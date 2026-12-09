package host

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseProcMapsDeduplicationAndDeleted(t *testing.T) {
	dir := t.TempDir()
	mapsFile := filepath.Join(dir, "maps")
	content := `7f1100000000-7f1100020000 r--p 00000000 08:01 12345 /usr/lib/x86_64-linux-gnu/libcrypto.so.3 (deleted)
7f1100020000-7f1100200000 r-xp 00020000 08:01 12345 /usr/lib/x86_64-linux-gnu/libcrypto.so.3 (deleted)
7f1100200000-7f1100250000 r--p 00000000 08:01 67890 /usr/lib/x86_64-linux-gnu/libssl.so.3
7f1100250000-7f1100290000 r-xp 00050000 08:01 67890 /usr/lib/x86_64-linux-gnu/libssl.so.3
7f1100300000-7f1100310000 rw-p 00000000 00:00 0 [heap]
`
	if err := os.WriteFile(mapsFile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	libs, err := ParseProcMapsCryptoLibs(mapsFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(libs) != 2 {
		t.Fatalf("expected 2 deduplicated crypto libs, got %d: %+v", len(libs), libs)
	}
	if !libs[0].Deleted || libs[0].LibraryKind != "libcrypto" || libs[0].DeviceInode != "08:01:12345" {
		t.Fatalf("expected deleted libcrypto entry, got %+v", libs[0])
	}
	if libs[1].Deleted || libs[1].LibraryKind != "libssl" {
		t.Fatalf("expected active libssl entry, got %+v", libs[1])
	}
}

func TestDiscoverListenersSyntheticProc(t *testing.T) {
	proc := t.TempDir()
	_ = os.MkdirAll(filepath.Join(proc, "net"), 0o700)
	// 0100007F:01BB == 127.0.0.1:443, st=0A, inode=99999
	tcpContent := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 99999 1 0000000000000000 100 0 0 10 0
`
	_ = os.WriteFile(filepath.Join(proc, "net", "tcp"), []byte(tcpContent), 0o600)
	_ = os.WriteFile(filepath.Join(proc, "net", "tcp6"), []byte("sl local_address rem_address st tx rx tr tm ret uid to inode\n"), 0o600)

	// Two worker PIDs sharing socket inode 99999
	for _, pid := range []string{"101", "102"} {
		fdDir := filepath.Join(proc, pid, "fd")
		_ = os.MkdirAll(fdDir, 0o700)
		_ = os.Symlink("socket:[99999]", filepath.Join(fdDir, "3"))
		_ = os.WriteFile(filepath.Join(proc, pid, "comm"), []byte("nginx\n"), 0o600)
		_ = os.WriteFile(filepath.Join(proc, pid, "stat"), []byte(pid+" (nginx) S 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 123456 0 0\n"), 0o600)
		_ = os.WriteFile(filepath.Join(proc, pid, "maps"), []byte("7f00-7f01 r-xp 0 08:01 555 /usr/lib/libcrypto.so.3 (deleted)\n"), 0o600)
	}

	disc := DiscoverListenersAndProcesses(proc)
	if len(disc.Listeners) != 1 {
		t.Fatalf("expected 1 listener, got %+v", disc.Listeners)
	}
	l := disc.Listeners[0]
	if l.Addr != "127.0.0.1:443" || l.OwnershipStatus != "resolved" || len(l.Owners) != 2 {
		t.Fatalf("expected 2 owners for 127.0.0.1:443, got %+v", l)
	}
	if len(l.Owners[0].CryptoLibs) != 1 || !l.Owners[0].CryptoLibs[0].Deleted {
		t.Fatalf("expected deleted libcrypto attribution, got %+v", l.Owners[0])
	}
}

func TestInspectSelfExecutable(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	res, err := InspectExecutable(exe)
	if err != nil {
		t.Fatalf("InspectExecutable failed on self: %v", err)
	}
	if res.GoVersion == "" {
		t.Fatalf("expected GoVersion from test binary buildinfo, got %+v", res)
	}
}
