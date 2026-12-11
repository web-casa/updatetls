//go:build windows

package probe

import "os"

func isTrustedHelperOwnedByRoot(_ os.FileInfo, _ string, _ *[]string) bool {
	return true
}
