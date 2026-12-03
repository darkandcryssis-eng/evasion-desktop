//go:build !windows

package main

func isHostsLockError(error) bool { return false }
