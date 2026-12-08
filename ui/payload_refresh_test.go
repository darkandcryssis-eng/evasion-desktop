package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBeginRuntimePurgesRuntimeOfAnotherBuild(t *testing.T) {
	rt := filepath.Join(t.TempDir(), "game-runtime")
	for name, body := range map[string]string{
		"evasion.exe":         "old engine",
		payloadDivertDLL:      "old dll",
		payloadDivertSys:      "old sys",
		"config-youtube.json": "old profile",
		"evasion.exe.tmp":     "leftover",
		payloadStampFile:      "another build",
	} {
		write(t, filepath.Join(rt, name), body)
	}
	write(t, filepath.Join(rt, "state", "gamefilter.json"), "kept")
	if !beginRuntime(rt, "this build") {
		t.Fatal("папка другой сборки не очищена")
	}
	entries, err := os.ReadDir(rt)
	if err != nil || len(entries) != 1 || entries[0].Name() != "state" {
		t.Fatalf("после очистки осталось %v (%v)", entries, err)
	}
	if got, _ := os.ReadFile(filepath.Join(rt, "state", "gamefilter.json")); string(got) != "kept" {
		t.Fatalf("состояние игрового движка = %q", got)
	}
}

func TestBeginRuntimeWithoutStampPurges(t *testing.T) {
	rt := filepath.Join(t.TempDir(), "runtime")
	write(t, filepath.Join(rt, payloadDivertSys), "from a version without stamps")
	if !beginRuntime(rt, "this build") {
		t.Fatal("папка без отпечатка не очищена")
	}
	if _, err := os.Stat(filepath.Join(rt, payloadDivertSys)); !os.IsNotExist(err) {
		t.Fatalf("старый драйвер остался: %v", err)
	}
}

func TestBeginRuntimeKeepsRuntimeOfSameBuild(t *testing.T) {
	rt := filepath.Join(t.TempDir(), "runtime")
	write(t, filepath.Join(rt, payloadStampFile), "this build")
	// Между обновлениями WinDivert можно заменить своей сборкой.
	write(t, filepath.Join(rt, payloadDivertDLL), "user build")
	if beginRuntime(rt, "this build") {
		t.Fatal("папка той же сборки очищена")
	}
	if got, _ := os.ReadFile(filepath.Join(rt, payloadDivertDLL)); string(got) != "user build" {
		t.Fatalf("WinDivert.dll = %q", got)
	}
}

// lockFile изображает занятый файл Windows: удалить нельзя, переименовать можно.
func lockFile(t *testing.T, name string) {
	t.Helper()
	t.Cleanup(func() { removeAll = os.RemoveAll })
	locked := func(base string) bool { return base == name || strings.HasSuffix(base, "-"+name) }
	removeAll = func(path string) error {
		if locked(filepath.Base(path)) {
			return os.ErrPermission
		}
		entries, _ := os.ReadDir(path)
		for _, e := range entries {
			if locked(e.Name()) {
				return os.ErrPermission
			}
		}
		return os.RemoveAll(path)
	}
}

func TestPurgeRuntimeMovesLockedFileAside(t *testing.T) {
	rt := filepath.Join(t.TempDir(), "runtime")
	write(t, filepath.Join(rt, payloadDivertSys), "busy")
	write(t, filepath.Join(rt, "evasion.exe"), "old")
	lockFile(t, payloadDivertSys)
	if !beginRuntime(rt, "this build") {
		t.Fatal("занятый файл не убран с места")
	}
	if entries, err := os.ReadDir(rt); err != nil || len(entries) != 0 {
		t.Fatalf("runtime не пуст: %v %v", entries, err)
	}
	moved, _ := filepath.Glob(filepath.Join(trashDir(rt), "*-"+payloadDivertSys))
	if len(moved) != 1 {
		t.Fatalf("в .old ожидался перенесённый файл, есть %v", moved)
	}
	// Блокировка снята — следующий запуск убирает остаток.
	removeAll = os.RemoveAll
	write(t, filepath.Join(rt, payloadStampFile), "this build")
	if beginRuntime(rt, "this build") {
		t.Fatal("повторная очистка той же сборки")
	}
	if _, err := os.Stat(trashDir(rt)); !os.IsNotExist(err) {
		t.Fatalf("папка .old осталась: %v", err)
	}
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}
