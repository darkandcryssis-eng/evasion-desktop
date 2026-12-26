//go:build !windows

package main

func runningProcesses(func(string) bool) ([]string, []string, error) {
	return nil, nil, errWindowsOnly
}
