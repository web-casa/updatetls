//go:build !windows

package probe

import (
	"fmt"
	"os"
	"syscall"
)

func isTrustedHelperOwnedByRoot(st os.FileInfo, cand string, warnings *[]string) bool {
	if os.Geteuid() != 0 {
		return true
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		if sys.Uid != 0 || st.Mode().Perm()&0o022 != 0 {
			if warnings != nil {
				*warnings = append(*warnings, fmt.Sprintf("skipped untrusted helper binary %s (uid=%d mode=%04o)", cand, sys.Uid, st.Mode().Perm()))
			}
			return false
		}
	}
	return true
}
