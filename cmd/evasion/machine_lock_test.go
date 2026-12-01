package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/fitting-1c/evasion/internal/enginelock"
)

func TestStateLockRefusesSecondCopyFromAnotherFolder(t *testing.T) {
	t.Setenv(machineLockEnv, t.TempDir())
	// Первая копия — другой живой процесс (родитель теста) со своей папкой state.
	first, err := acquireStateLock(t.TempDir(), "engine.lock", "tcp", os.Getppid())
	if err != nil {
		t.Fatal(err)
	}
	otherDir := t.TempDir()
	if _, err := acquireStateLock(otherDir, "engine.lock", "tcp", 0); !errors.Is(err, enginelock.ErrConflict) {
		t.Fatalf("вторая копия с тем же контуром должна получить отказ, получено %v", err)
	}
	if live, _ := enginelock.ListLive(filepath.Join(otherDir, "engine.lock"), nil); len(live) != 0 {
		t.Fatalf("после отказа остался локальный замок: %v", live)
	}
	// Другой контур той же машины не мешает.
	games, err := acquireStateLock(otherDir, "game-engine.lock", "games", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer games.Release()
	if err := first.Release(); err != nil {
		t.Fatal(err)
	}
	again, err := acquireStateLock(otherDir, "engine.lock", "tcp", 0)
	if err != nil {
		t.Fatalf("после выхода первой копии запуск должен пройти: %v", err)
	}
	_ = again.Release()
}

func TestStateLockWorksWithoutSharedDir(t *testing.T) {
	// Общий каталог лежит «внутри» обычного файла: создать его нельзя.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv(machineLockEnv, filepath.Join(file, "locks"))
	lock, err := acquireStateLock(t.TempDir(), "engine.lock", "tcp", 0)
	if err != nil {
		t.Fatalf("недоступный общий каталог не должен мешать запуску: %v", err)
	}
	_ = lock.Release()
}
