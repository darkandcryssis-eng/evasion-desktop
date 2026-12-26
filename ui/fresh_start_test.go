package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestWindowsPreviewUsesSeparateData(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows data directory")
	}
	dir := t.TempDir()
	t.Setenv("LOCALAPPDATA", dir)
	old := appVersion
	t.Cleanup(func() { appVersion = old })
	for version, folder := range map[string]string{"2.0.113": "Evasion", "2.0.113-test.1": "Evasion-Test"} {
		appVersion = version
		if got := dataDir(); got != filepath.Join(dir, folder) {
			t.Errorf("dataDir for %s: %s", version, got)
		}
	}
}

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
	keep := []string{"launch-settings.json", "game-filter.json", "telegram-proxy.json", customIPsFile, "reports/settings.json", "reports/outbox/1.json",
		"Evasion.exe", "Evasion.exe.old", ".evasion-update-1234/ready",
		"runtime/WinDivert.dll", "state/warp-albion.json", "state/discord-addr.json", "state/warp-meta.json", "state/warp-meta-profile", "state/warp-meta-hosts.json", "state/warp-discord-voice.json", "state/warp-telegram.json", "state/warp-proven.json", "state/youtube-image-addr.json", "state/system.json", "state/engine.lock.guard",
		"state/rotation.json", "state/evolved.json", "state/telegram_rotation.json", "state/youtube-known-good.json"}
	gone := []string{"state/events.jsonl", "state/transport-direct.json", "state/conndiag.json", "state/discord-proxy.json", "state/warp-hosts.json", "state/warp.json", "game-route.dat", "runtime/xray.exe",
		"telegram-routes-abc.json", "youtube-profile-abc.json", "crash.log", "session.json", "game-runtime/state/gamefilter.json", "config.json", "icon.png", "telegram-disconnects.jsonl", "runtime/evasion.exe", "runtime/old-tool/bin/tool.exe"}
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
	write("state/events.jsonl")
	if cleanDataAfterUpdate(dir, "0.1.70", exe) {
		t.Fatal("same version cleaned twice")
	}
	if _, err := os.Stat(filepath.Join(dir, "state/events.jsonl")); err != nil {
		t.Fatal("state of the current version removed")
	}
	if cleanDataAfterUpdate(dir, "dev", exe) {
		t.Fatal("dev build must not clean")
	}
}

func TestPendingUpdateDoesNotWipePreviousConfiguration(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "Evasion.exe")
	stage := updateDirPrefix + "1234"
	if err := os.Mkdir(filepath.Join(dir, stage), 0o700); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, payloadConfig)
	marker := filepath.Join(dir, installedVersionFile)
	for path, value := range map[string]string{config: "custom config", marker: "0.1.69\n"} {
		if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if cleanStartupData(dir, "0.1.70", exe, []string{updateReadyFlag + stage + ":0.1.70"}) {
		t.Fatal("unconfirmed update triggered cleanup")
	}
	if cleanStartupData(dir, "0.1.70", exe, []string{updateReadyFlag + stage + ":0.1.71"}) {
		t.Fatal("wrong candidate version triggered cleanup")
	}
	if cleanStartupData(dir, "0.1.69", exe, []string{updateRolledBackFlag}) {
		t.Fatal("rollback triggered cleanup")
	}
	for path, want := range map[string]string{config: "custom config", marker: "0.1.69\n"} {
		if b, err := os.ReadFile(path); err != nil || string(b) != want {
			t.Fatalf("%s = %q (%v), want %q", path, b, err, want)
		}
	}
	if !cleanStartupData(dir, "0.1.70", exe, nil) {
		t.Fatal("ordinary launch did not migrate")
	}
}

func TestVerifiedUpdateDoesNotWipeNewRoutingStateOnRestart(t *testing.T) {
	dir := t.TempDir()
	if err := writeInstalledVersion(dir, "0.1.69"); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	routes := filepath.Join(state, "rtctrack.json")
	if err := os.WriteFile(routes, []byte("new routing state"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeInstalledVersion(dir, "0.1.70"); err != nil {
		t.Fatal(err)
	}
	if cleanStartupData(dir, "0.1.70", "", nil) {
		t.Fatal("restart purged the state of a verified update")
	}
	if b, err := os.ReadFile(routes); err != nil || string(b) != "new routing state" {
		t.Fatalf("routing state = %q (%v)", b, err)
	}
}

func TestSweepUpdateLeftovers(t *testing.T) {
	now := time.Now()
	setup := func(stageAge time.Duration) (string, string) {
		dir := t.TempDir()
		exe := filepath.Join(dir, "Evasion.exe")
		stage := filepath.Join(dir, updateDirPrefix+"1234")
		write(t, filepath.Join(stage, "download.exe"), "partial")
		for _, p := range []string{exe, exe + ".old", exe + ".new", filepath.Join(dir, "notes.txt")} {
			write(t, p, "x")
		}
		if err := os.Chtimes(stage, now.Add(-stageAge), now.Add(-stageAge)); err != nil {
			t.Fatal(err)
		}
		return exe, stage
	}
	exists := func(p string) bool { _, err := os.Lstat(p); return err == nil }

	exe, stage := setup(2 * staleUpdateAge)
	sweepUpdateLeftovers(exe, now)
	for _, p := range []string{stage, exe + ".old", exe + ".new"} {
		if exists(p) {
			t.Errorf("%s остался", p)
		}
	}
	for _, p := range []string{exe, filepath.Join(filepath.Dir(exe), "notes.txt")} {
		if !exists(p) {
			t.Errorf("%s удалён", p)
		}
	}

	exe, stage = setup(time.Minute)
	sweepUpdateLeftovers(exe, now)
	for _, p := range []string{stage, exe + ".old", exe} {
		if !exists(p) {
			t.Errorf("идущее обновление: %s удалён", p)
		}
	}
}

func TestAwaitDiscordAddress(t *testing.T) {
	path := filepath.Join(t.TempDir(), discordAddrFile)
	started := time.Now()
	if awaitDiscordAddress(path, started, 150*time.Millisecond, 10*time.Millisecond) {
		t.Fatal("адрес признан известным без файла")
	}
	if time.Since(started) < 150*time.Millisecond {
		t.Fatal("ожидание кончилось раньше срока")
	}

	stamp := func(at time.Time) string {
		return `{"addrs":["162.159.136.232"],"at":"` + at.UTC().Format(time.RFC3339) + `"}`
	}
	// Файл прошлого запуска не годится: адрес ещё не перепроверен.
	write(t, path, stamp(time.Now().Add(-time.Hour)))
	if discordAddressKnown(path, time.Now()) {
		t.Fatal("адрес прошлого запуска признан годным")
	}
	write(t, path, `{"addrs":[],"at":"`+time.Now().Add(time.Minute).UTC().Format(time.RFC3339)+`"}`)
	if discordAddressKnown(path, time.Now()) {
		t.Fatal("пустой список признан годным")
	}

	// Движок уже записал адрес после своего запуска: Discord стартует без задержки.
	started = time.Now()
	write(t, path, stamp(started.Add(time.Second)))
	if !awaitDiscordAddress(path, started, 5*time.Second, 10*time.Millisecond) || time.Since(started) > time.Second {
		t.Fatal("известный адрес заставил ждать")
	}

	// Адрес появляется во время ожидания.
	_ = os.Remove(path)
	go func() {
		time.Sleep(60 * time.Millisecond)
		_ = os.WriteFile(path, []byte(stamp(time.Now().Add(time.Second))), 0o644)
	}()
	started = time.Now()
	if !awaitDiscordAddress(path, started, 5*time.Second, 10*time.Millisecond) || time.Since(started) > 2*time.Second {
		t.Fatal("появившийся адрес не замечен")
	}
}
