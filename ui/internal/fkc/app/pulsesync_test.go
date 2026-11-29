package app

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/fitting-1c/evasion-ui/internal/fkc/ym"
)

func TestPulseSyncDetect(t *testing.T) {
	dir := t.TempDir()
	if pulseSyncMod(dir) || pulseSyncMod("") {
		t.Fatal("мод найден в пустой папке")
	}
	unpacked := ym.ASARPath(dir) + ".unpacked"
	os.MkdirAll(unpacked, 0755)
	os.WriteFile(filepath.Join(unpacked, ".pulsesync_unpacked_checksum"), []byte("x"), 0644)
	if !pulseSyncMod(dir) {
		t.Fatal("мод PulseSync не найден")
	}

	cfg := t.TempDir()
	switch runtime.GOOS {
	case "windows":
		t.Setenv("APPDATA", cfg)
	case "darwin":
		t.Setenv("HOME", cfg)
		cfg = filepath.Join(cfg, "Library", "Application Support")
	default:
		t.Setenv("XDG_CONFIG_HOME", cfg)
	}
	addons := filepath.Join(cfg, "PulseSync", "addons")
	write := func(id, meta string) {
		os.MkdirAll(filepath.Join(addons, id), 0755)
		os.WriteFile(filepath.Join(addons, id, "metadata.json"), []byte(meta), 0644)
	}
	write("a", `{"name":"BetterQueue"}`)
	write("b", `не json`)
	if pulseSyncAddon() {
		t.Fatal("аддон FckCensor найден, хотя его нет")
	}
	write("c", `{"name":"FckCensor","version":"2.1.2"}`)
	if !pulseSyncAddon() {
		t.Fatal("аддон FckCensor не найден")
	}
}
