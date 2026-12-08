//go:build !windows

package main

func startAsDesktopUser(exe string, args ...string) error {
	return startBrowserMusicCommand(exe, args...)
}
