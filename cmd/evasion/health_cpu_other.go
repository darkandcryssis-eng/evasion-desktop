//go:build !windows

package main

import (
	"syscall"
	"time"
)

// processCPUTime — время процессора, занятое процессом (ядро и пользователь).
func processCPUTime() time.Duration {
	var ru syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &ru) != nil {
		return 0
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}
