//go:build !linux && !windows

package host

import "runtime"

// DiscoverListenersAndProcesses returns a non-Linux/non-Windows stub so the unified updatetls binary compiles cleanly on macOS/BSD.
func DiscoverListenersAndProcesses(_ string) *DiscoveryResult {
	return &DiscoveryResult{
		Listeners:     []ListenerEntry{},
		NamespaceNote: "Native OS listener discovery is unavailable on " + runtime.GOOS + "; use explicit --target flags, `scan`, or `diff`.",
		Warnings:      []string{"Skipped native listener discovery on " + runtime.GOOS + " host."},
	}
}
