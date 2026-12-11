//go:build !windows

package host

// ReadWindowsOSInfo returns false on non-Windows hosts.
func ReadWindowsOSInfo() (WindowsVersionInfo, bool) {
	return WindowsVersionInfo{}, false
}

// ReadWindowsMachineGUID returns empty string on non-Windows hosts.
func ReadWindowsMachineGUID() string {
	return ""
}

// CollectWindowsSchannelSnapshot returns false on non-Windows hosts.
func CollectWindowsSchannelSnapshot() (WindowsSchannelSnapshot, bool) {
	return WindowsSchannelSnapshot{}, false
}
