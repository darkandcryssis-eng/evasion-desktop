package main

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestRelearnNetworkForgetsOnlyThisNetwork(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	oldRun, oldExtract := forgetNetworkRun, relearnExtract
	t.Cleanup(func() { forgetNetworkRun, relearnExtract = oldRun, oldExtract })
	relearnExtract = func(layout) error { return nil }
	var gotEngine, gotDir string
	forgetNetworkRun = func(engine, dir string) ([]byte, error) {
		gotEngine, gotDir = engine, dir
		return []byte(`{"removed":2}`), nil
	}
	l, err := resolveLayout()
	if err != nil {
		t.Fatal(err)
	}
	keep := []string{"settings.json", "warp-account.json"}
	for _, name := range keep {
		_ = os.WriteFile(l.Base+string(os.PathSeparator)+name, []byte("{}"), 0o644)
	}
	if network := networkFingerprint(); network != "" {
		_ = os.WriteFile(profilePath(l.Base, network), []byte("{}"), 0o644)
		_ = os.WriteFile(profilePath(l.Base, "other"), []byte("{}"), 0o644)
	}
	a := &App{engine: newEngineManager()}
	msg, err := a.RelearnNetwork()
	if err != nil {
		t.Fatal(err)
	}
	if gotEngine != l.Engine || gotDir != l.Base {
		t.Fatalf("команда запущена как %q в %q", gotEngine, gotDir)
	}
	if !strings.Contains(msg, "стёрто") || !strings.Contains(msg, "при включении обхода") {
		t.Fatalf("сообщение %q", msg)
	}
	if phase := a.engine.snapshot().Phase; phase != phaseStopped {
		t.Fatalf("выключенный обход запустился: %s", phase)
	}
	for _, name := range keep {
		if _, err := os.Stat(l.Base + string(os.PathSeparator) + name); err != nil {
			t.Fatalf("%s удалён", name)
		}
	}
	if network := networkFingerprint(); network != "" {
		if _, err := os.Stat(profilePath(l.Base, network)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("профиль YouTube этой сети не стёрт")
		}
		if _, err := os.Stat(profilePath(l.Base, "other")); err != nil {
			t.Fatal("профиль другой сети стёрт")
		}
	}
	forgetNetworkRun = func(string, string) ([]byte, error) {
		return []byte("сначала остановите обход\n"), errors.New("exit status 1")
	}
	if _, err := a.RelearnNetwork(); err == nil || !strings.Contains(err.Error(), "сначала остановите обход") {
		t.Fatalf("ошибка движка потеряна: %v", err)
	}
}
