//go:build !windows

package main

func enablePlatformVT() bool {
	return true
}
