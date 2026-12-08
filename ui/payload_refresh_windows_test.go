//go:build windows

package main

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestHelperStayAlive(t *testing.T) {
	if os.Getenv("EVASION_TEST_STAY_ALIVE") == "" {
		t.Skip("вспомогательный процесс")
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// Работающий из папки движка процесс держит свой файл: Windows не даёт его
// удалить. Очистка всё равно должна освободить папку для новой сборки.
func TestBeginRuntimeFreesFolderWithRunningEngine(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	rt := filepath.Join(t.TempDir(), "runtime")
	engine := filepath.Join(rt, "evasion.exe")
	if err := os.MkdirAll(rt, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(engine, body, 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(rt, payloadDivertDLL), "old dll")
	cmd := exec.Command(engine, "-test.run=^TestHelperStayAlive$")
	cmd.Env = append(os.Environ(), "EVASION_TEST_STAY_ALIVE=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			_ = stdin.Close()
			_ = cmd.Wait()
		}
	}
	defer stop()
	time.Sleep(300 * time.Millisecond)
	if os.Remove(engine) == nil {
		t.Skip("система позволила удалить файл работающего процесса")
	}
	if !beginRuntime(rt, "this build") {
		t.Fatal("папка с работающим старым движком не освобождена")
	}
	if entries, err := os.ReadDir(rt); err != nil || len(entries) != 0 {
		t.Fatalf("в папке осталось %v (%v)", entries, err)
	}
	if err := writeAtomic(engine, []byte("new engine")); err != nil {
		t.Fatalf("новый движок не записался: %v", err)
	}
	stop()
	if beginRuntime(rt, "next build") != true {
		t.Fatal("следующая сборка не очистила папку")
	}
	if _, err := os.Stat(trashDir(rt)); !os.IsNotExist(err) {
		t.Fatalf("папка .old осталась после завершения старого движка: %v", err)
	}
}
