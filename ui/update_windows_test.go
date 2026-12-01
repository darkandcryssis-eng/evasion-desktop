package main

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestUpdateBackupProcess(t *testing.T) {
	dir := os.Getenv("EVASION_TEST_UPDATE_BACKUP")
	if dir == "" {
		return
	}
	if err := signalUpdateReady(dir); err != nil {
		t.Fatal(err)
	}
	for t.Context().Err() == nil {
		if _, err := os.Stat(filepath.Join(dir, "release")); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestWindowsUpdateCanRelaunchAndRestoreRunningBackup(t *testing.T) {
	dir := t.TempDir()
	candidate := filepath.Join(dir, "Evasion.exe")
	old := candidate + ".old"
	src, err := os.Open(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	dst, err := os.Create(old)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(dst, src)
	if closeErr := dst.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(candidate, []byte("broken candidate"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, old, "-test.run=^TestUpdateBackupProcess$")
	cmd.Env = append(os.Environ(), "EVASION_TEST_UPDATE_BACKUP="+dir)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait(); close(done) }()
	defer func() { cancel(); <-done }()
	if err := waitForUpdateWindow(ctx, dir, done); err != nil {
		t.Fatalf("backup did not launch: %v", err)
	}
	if err := os.Rename(old, candidate); err != nil {
		t.Fatalf("could not restore the running backup: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "release"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
