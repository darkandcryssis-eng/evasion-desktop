package main

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// Исключение Windows Go печатает только в stderr, мимо SetCrashOutput, а у
// оконного приложения stderr никуда не ведёт. stderr.previous.log всегда
// относится к предыдущему запуску.
var stderrLog *os.File

func captureStderr(dir string) {
	path, previous := filepath.Join(dir, "stderr.log"), filepath.Join(dir, "stderr.previous.log")
	if os.Rename(path, previous) != nil {
		_ = os.Remove(previous)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	if windows.SetStdHandle(windows.STD_ERROR_HANDLE, windows.Handle(f.Fd())) != nil {
		_ = f.Close()
		return
	}
	stderrLog = f
}
