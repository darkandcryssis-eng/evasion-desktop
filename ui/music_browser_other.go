//go:build !windows

package main

func startWindowsMusicBrowser(exe string) error { return startBrowserMusicCommand(exe) }
