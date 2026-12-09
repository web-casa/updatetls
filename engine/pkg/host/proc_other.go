//go:build !linux

package host

import "runtime"

// DiscoverListenersAndProcesses gracefully skips Linux procfs discovery on non-Linux hosts (e.g. macOS).
// Active --target probes, online `scan`, and offline `diff` remain fully supported.
func DiscoverListenersAndProcesses(_ string) *DiscoveryResult {
	return &DiscoveryResult{
		Listeners:     []ListenerEntry{},
		NamespaceNote: "Linux /proc listener and process-map discovery is unavailable on " + runtime.GOOS + "; use explicit --target flags, `scan`, or `diff`.",
		Warnings:      []string{"Skipped Linux /proc discovery on " + runtime.GOOS + " host."},
	}
}
