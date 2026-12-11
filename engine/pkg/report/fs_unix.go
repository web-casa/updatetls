//go:build !windows

package report

import (
	"fmt"
	"os"
	"syscall"
)

func openRegularNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

func checkDirOwnership(info os.FileInfo, outDir string) error {
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("output directory %s is not owned by current user (uid=%d)", outDir, os.Geteuid())
	}
	if info.Mode().Perm()&0o002 != 0 {
		return fmt.Errorf("refusing to write into world-writable directory %s (mode %04o)", outDir, info.Mode().Perm())
	}
	return nil
}
