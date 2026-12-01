package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCleanDataAfterUpdateKeepsSettings(t *testing.T) {
	dir := t.TempDir()
	write := func(rel string) {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	keep := []string{"launch-settings.json", "game-filter.json", "telegram-proxy.json", customIPsFile, gameRouteFile, "reports/settings.json", "reports/outbox/1.json",
		"Evasion.exe", "Evasion.exe.old", ".evasion-update-1234/ready",
		"runtime/WinDivert.dll", "runtime/xray.exe", "state/warp.json", "state/system.json", "state/engine.lock.guard"}
	gone := []string{"state/rotation.json", "state/events.jsonl", "state/youtube-known-good.json", "state/warp-hosts.json",
		"telegram-routes-abc.json", "youtube-profile-abc.json", "crash.log", "session.json", "game-runtime/state/gamefilter.json", "config.json", "icon.png", "telegram-disconnects.jsonl", "runtime/evasion.exe", "runtime/zapret/bin/winws2.exe"}
	for _, f := range append(append([]string{}, keep...), gone...) {
		write(f)
	}
	exe := filepath.Join(dir, "Evasion.exe")
	if !cleanDataAfterUpdate(dir, "0.1.70", exe) {
		t.Fatal("first run after update must clean")
	}
	for _, f := range keep {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("%s removed", f)
		}
	}
	for _, f := range gone {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			t.Errorf("%s kept", f)
		}
	}
	write("state/rotation.json")
	if cleanDataAfterUpdate(dir, "0.1.70", exe) {
		t.Fatal("same version cleaned twice")
	}
	if _, err := os.Stat(filepath.Join(dir, "state/rotation.json")); err != nil {
		t.Fatal("state of the current version removed")
	}
	if cleanDataAfterUpdate(dir, "dev", exe) {
		t.Fatal("dev build must not clean")
	}
}
