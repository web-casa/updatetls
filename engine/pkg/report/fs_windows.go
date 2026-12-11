//go:build windows

package report

import (
	"fmt"
	"os"
)

func openRegularNoFollow(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing to open non-regular file or symlink %s", path)
	}
	return os.Open(path)
}

func checkDirOwnership(_ os.FileInfo, _ string) error {
	// Windows NTFS ACLs do not expose POSIX UID / world-writable mode bits via os.FileInfo.
	return nil
}
