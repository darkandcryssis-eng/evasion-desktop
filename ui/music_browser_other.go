//go:build !windows

package main

func startWindowsMusicBrowser(exe, url string) error { return startBrowserMusicCommand(exe, url) }
