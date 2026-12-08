//go:build !windows

package main

func openTelegramLink(_ string, open func()) bool {
	open()
	return true
}
