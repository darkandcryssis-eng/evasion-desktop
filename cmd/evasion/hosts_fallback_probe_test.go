package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fitting-1c/evasion/internal/config"
)

func TestStartTransportFallbackHostsAccess(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	originalPath := systemHostsPath
	t.Cleanup(func() { systemHostsPath = originalPath })
	fallback := config.TransportFallback{Enabled: true, Entries: []config.TransportFallbackEntry{{
		SafeIP: "192.0.2.1", Domains: []string{"gateway.example.org"},
	}}}
	for _, tc := range []struct {
		name            string
		path            string
		elevated        bool
		readOnly        bool
		wantHostWarning string
	}{
		{name: "cannot read", path: dir, elevated: true, wantHostWarning: "чтение hosts"},
		{name: "cannot write", path: filepath.Join(dir, "missing", "hosts"), elevated: true, wantHostWarning: "открытие hosts для записи"},
		{name: "already applied but read-only", path: filepath.Join(dir, "read-only-hosts"), elevated: true, readOnly: true, wantHostWarning: "открытие hosts для записи"},
		{name: "not elevated", path: dir},
		{name: "writable", path: filepath.Join(dir, "hosts"), elevated: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			systemHostsPath = tc.path
			if tc.readOnly {
				if _, err := applyFallback(fallback); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(tc.path, 0444); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(tc.path, 0644) })
				if file, err := os.OpenFile(tc.path, os.O_WRONLY, 0); err == nil {
					_ = file.Close()
					t.Skip("test process can open read-only files for writing")
				}
			}
			var logs bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&logs, nil))
			probe := func(context.Context, string, string) error { return nil }
			stop, err := startTransportFallback(t.Context(), fallback, logger, probe, func() (bool, bool) {
				return tc.elevated, true
			})
			if stop != nil {
				t.Cleanup(stop)
			}
			if !tc.elevated {
				if err == nil || !strings.Contains(err.Error(), "нет прав администратора") || stop != nil || logs.Len() != 0 {
					t.Fatalf("expected an administrator error without a monitor or log, got %v; log = %q", err, &logs)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantHostWarning != "" {
				if stop != nil || transportFallbackNudge.Load() != nil {
					t.Fatal("hosts failure started a fallback monitor")
				}
				var event struct {
					Level string `json:"level"`
					Msg   string `json:"msg"`
					Error string `json:"ошибка"`
				}
				if err := json.Unmarshal(logs.Bytes(), &event); err != nil {
					t.Fatal(err)
				}
				if event.Level != "WARN" || event.Msg != "Файл hosts закрыт для записи, обход работает без запасных адресов" || !strings.Contains(event.Error, tc.wantHostWarning) {
					t.Fatalf("unexpected warning: %+v", event)
				}
				return
			}
			if stop == nil || transportFallbackNudge.Load() == nil {
				t.Fatal("writable hosts did not start a fallback monitor")
			}
			data, err := os.ReadFile(tc.path)
			if err != nil || !bytes.Contains(data, []byte("192.0.2.1 gateway.example.org")) {
				t.Fatalf("hosts entry missing: %q, %v", data, err)
			}
		})
	}
}

type hostsFileWithSyncFailure struct {
	*os.File
	failures int
}

func (f *hostsFileWithSyncFailure) Sync() error {
	if f.failures > 0 {
		f.failures--
		return &os.PathError{Op: "sync", Path: f.Name(), Err: os.ErrPermission}
	}
	return f.File.Sync()
}

func TestReplaceHostsContentsAfterSyncFailure(t *testing.T) {
	original := []byte("\xef\xbb\xbf127.0.0.1 localhost\r\n")
	replacement := []byte("192.0.2.1 gateway.example.org\r\n")
	for _, tc := range []struct {
		name     string
		failures int
	}{
		{name: "restored", failures: 1},
		{name: "restore failed", failures: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "hosts")
			if err := os.WriteFile(path, original, 0644); err != nil {
				t.Fatal(err)
			}
			f, err := os.OpenFile(path, os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			fault := &hostsFileWithSyncFailure{File: f, failures: tc.failures}
			err = replaceHostsContents(fault, replacement, original)
			if !errors.Is(err, os.ErrPermission) || fault.failures != 0 {
				t.Fatalf("expected write and restore attempts: %v", err)
			}
			var unavailableErr *hostsUnavailableError
			if tc.failures == 2 {
				if errors.As(err, &unavailableErr) || !strings.Contains(err.Error(), "не удалось восстановить hosts") {
					t.Fatalf("failed restore should remain fatal: %v", err)
				}
				return
			}
			if !errors.As(err, &unavailableErr) {
				t.Fatalf("successful restore should allow startup without fallback: %v", err)
			}
			got, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(got, original) {
				t.Fatalf("hosts contents = %q, %v; want byte-for-byte original %q", got, err, original)
			}
		})
	}
}

func TestSelectHealthyTransportFallbackUsesFirstSuccessfulInConfiguredOrder(t *testing.T) {
	fallback := config.TransportFallback{Enabled: true, Entries: []config.TransportFallbackEntry{{
		SafeIP:  "192.0.2.1",
		SafeIPs: []string{"192.0.2.2", "192.0.2.3", "192.0.2.1"},
		Domains: []string{"gateway.example.org", "media.example.org"},
	}}}
	started := make(chan string, 3)
	release := make(chan struct{})
	done := make(chan config.TransportFallback, 1)
	go func() {
		selected, _ := selectHealthyTransportFallback(context.Background(), fallback, func(_ context.Context, ip, sni string) error {
			if sni != fallback.Entries[0].Domains[0] {
				t.Errorf("TLS ServerName = %q", sni)
			}
			started <- ip
			<-release
			if ip == "192.0.2.1" {
				return errors.New("unreachable")
			}
			return nil
		})
		done <- selected
	}()

	seen := make(map[string]bool)
	for range 3 {
		select {
		case ip := <-started:
			seen[ip] = true
		case <-time.After(5 * time.Second):
			close(release)
			t.Fatal("candidates were not probed concurrently")
		}
	}
	close(release)
	selected := <-done
	if len(seen) != 3 {
		t.Fatalf("probed candidates = %v", seen)
	}
	if len(selected.Entries) != 1 || selected.Entries[0].SafeIP != "192.0.2.2" {
		t.Fatalf("selected entries = %+v", selected.Entries)
	}
	if len(selected.Entries[0].SafeIPs) != 0 {
		t.Fatal("selected hosts entry should contain only the chosen IP")
	}
}

func TestSelectHealthyTransportFallbackKeepsFirstWhenAllUnhealthy(t *testing.T) {
	fallback := config.TransportFallback{Enabled: true, Entries: []config.TransportFallbackEntry{{
		SafeIP:  "192.0.2.1",
		SafeIPs: []string{"192.0.2.2"},
		Domains: []string{"gateway.example.org"},
	}}}
	selected, unavailable := selectHealthyTransportFallback(context.Background(), fallback, func(context.Context, string, string) error {
		return errors.New("unreachable")
	})
	if len(selected.Entries) != 1 || selected.Entries[0].SafeIP != "192.0.2.1" {
		t.Fatalf("first candidate must be kept: %+v", selected.Entries)
	}
	if len(unavailable) != 1 || unavailable[0].Domains[0] != "gateway.example.org" {
		t.Fatalf("unavailable entries = %+v", unavailable)
	}
}

// Группы проверяются одновременно: при DPI каждая проверка ждёт таймаут, и
// по очереди это складывалось в долгое включение. Порядок групп сохраняется.
func TestSelectHealthyTransportFallbackProbesEntriesConcurrently(t *testing.T) {
	fallback := config.TransportFallback{Enabled: true, Entries: []config.TransportFallbackEntry{
		{SafeIP: "192.0.2.1", Domains: []string{"a.example.org"}},
		{SafeIP: "192.0.2.2", SafeIPs: []string{"192.0.2.3"}, Domains: []string{"b.example.org"}},
		{Domains: []string{"empty.example.org"}},
		{SafeIP: "192.0.2.4", Domains: []string{"c.example.org"}},
	}}
	const live = 4 // кандидатов у непустых групп
	started := make(chan struct{}, live)
	release := make(chan struct{})
	done := make(chan []config.TransportFallbackEntry, 1)
	var selected config.TransportFallback
	go func() {
		var unavailable []config.TransportFallbackEntry
		selected, unavailable = selectHealthyTransportFallback(context.Background(), fallback, func(_ context.Context, ip, _ string) error {
			started <- struct{}{}
			<-release
			if ip == "192.0.2.2" || ip == "192.0.2.4" {
				return errors.New("blocked")
			}
			return nil
		})
		done <- unavailable
	}()
	for range live {
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			close(release)
			t.Fatal("entries were not probed concurrently")
		}
	}
	close(release)
	unavailable := <-done
	got := []string{}
	for _, e := range selected.Entries {
		got = append(got, e.Domains[0]+"="+e.SafeIP)
	}
	want := []string{"a.example.org=192.0.2.1", "b.example.org=192.0.2.3", "c.example.org=192.0.2.4"}
	if len(got) != len(want) {
		t.Fatalf("selected = %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("selected = %v, want %v", got, want)
		}
	}
	if len(unavailable) != 2 || unavailable[0].Domains[0] != "empty.example.org" || unavailable[1].Domains[0] != "c.example.org" {
		t.Fatalf("unavailable = %+v", unavailable)
	}
}

// Журнал смены адреса называет группу по первому домену и показывает «было → стало».
func TestTransportFallbackDiffAndSchedule(t *testing.T) {
	a := config.TransportFallback{Entries: []config.TransportFallbackEntry{{SafeIP: "192.0.2.1", Domains: []string{"gateway.example.org"}}, {SafeIP: "192.0.2.5", Domains: []string{"cdn.example.org"}}}}
	b := config.TransportFallback{Entries: []config.TransportFallbackEntry{{SafeIP: "192.0.2.2", Domains: []string{"gateway.example.org"}}, {SafeIP: "192.0.2.5", Domains: []string{"cdn.example.org"}}}}
	if got := transportFallbackDiff(a, b); got != "gateway.example.org: 192.0.2.1 → 192.0.2.2" {
		t.Fatalf("diff = %q", got)
	}
	if transportFallbackDiff(a, a) != "" {
		t.Fatal("одинаковый выбор дал разницу")
	}
	if transportFallbackNextCheck(1) != transportFallbackConfirmCheck || transportFallbackNextCheck(2) != transportFallbackCheckInterval {
		t.Fatal("после первой проверки должна идти подтверждающая, дальше — обычный интервал")
	}
}

// Перепроверка держится за адрес, который уже стоит в hosts: рабочий не
// меняется на ожившего соседа выше по списку, а без прошедших кандидатов не
// уходит на первый по списку.
func TestSelectHealthyTransportFallbackPrefersCurrent(t *testing.T) {
	fallback := config.TransportFallback{Enabled: true, Entries: []config.TransportFallbackEntry{{
		SafeIP:  "192.0.2.1",
		SafeIPs: []string{"192.0.2.2", "192.0.2.3"},
		Domains: []string{"www.example.org", "cdn.example.org"},
	}}}
	prefer := map[string]string{"www.example.org": "192.0.2.3"}
	pick := func(healthy ...string) string {
		selected, _ := selectHealthyTransportFallbackFrom(context.Background(), fallback, func(_ context.Context, ip, _ string) error {
			for _, h := range healthy {
				if h == ip {
					return nil
				}
			}
			return errors.New("unreachable")
		}, prefer, nil)
		return selected.Entries[0].SafeIP
	}
	if got := pick("192.0.2.1", "192.0.2.3"); got != "192.0.2.3" {
		t.Fatalf("working current address replaced with %s", got)
	}
	if got := pick(); got != "192.0.2.3" {
		t.Fatalf("with no healthy candidate the current address must stay, got %s", got)
	}
	if got := pick("192.0.2.2"); got != "192.0.2.2" {
		t.Fatalf("broken current address must move to a healthy one, got %s", got)
	}
}

func TestFallbackCovers(t *testing.T) {
	domains := []string{"instagram.com", "cdninstagram.com", "gateway.discord.gg"}
	for sni, want := range map[string]bool{
		"instagram.com": true, "www.instagram.com": true, "scontent-arn2-1.cdninstagram.com": true,
		"gateway.discord.gg": true, "GATEWAY.discord.gg.": true,
		"notinstagram.com": false, "discord.gg": false, "": false,
	} {
		if got := fallbackCovers(domains, sni); got != want {
			t.Errorf("fallbackCovers(%q) = %v, want %v", sni, got, want)
		}
	}
}

func TestNudgeTransportFallbackWithoutMonitor(t *testing.T) {
	// Без запущенной перепроверки вызов из движка ничего не делает и не падает.
	transportFallbackNudge.Store(nil)
	nudgeTransportFallback("www.instagram.com")
}

// Запасные адреса молчат, а настоящий адрес домена отвечает — домен снимается
// с hosts (остаётся обычному DNS), а не закрепляется за мёртвым адресом.
func TestTransportFallbackUnpinsWhenOnlyDirectAddressWorks(t *testing.T) {
	fallback := config.TransportFallback{Entries: []config.TransportFallbackEntry{
		{SafeIPs: []string{"192.0.2.1", "192.0.2.2"}, Domains: []string{"gateway.example.org"}},
		{SafeIPs: []string{"192.0.2.5"}, Domains: []string{"cdn.example.org"}},
	}}
	probe := func(_ context.Context, ip, _ string) error {
		if ip == "198.51.100.7" || ip == "192.0.2.5" {
			return nil
		}
		return errors.New("unreachable")
	}
	direct := func(context.Context, string) (string, error) { return "198.51.100.7", nil }
	selected, unavailable := selectHealthyTransportFallbackFrom(context.Background(), fallback, probe, nil, direct)
	if len(unavailable) != 0 {
		t.Fatalf("unavailable = %+v", unavailable)
	}
	if len(selected.Entries) != 1 || selected.Entries[0].Domains[0] != "cdn.example.org" || selected.Entries[0].SafeIP != "192.0.2.5" {
		t.Fatalf("selected = %+v, want only the cdn pin", selected.Entries)
	}
	// Настоящий адрес тоже молчит — остаётся прежнее поведение: первый кандидат.
	dead := func(context.Context, string) (string, error) { return "203.0.113.9", nil }
	selected, unavailable = selectHealthyTransportFallbackFrom(context.Background(), fallback, probe, nil, dead)
	if len(unavailable) != 1 || len(selected.Entries) != 2 || selected.Entries[0].SafeIP != "192.0.2.1" {
		t.Fatalf("selected = %+v unavailable = %+v", selected.Entries, unavailable)
	}
}

func TestTransportDirectIsRememberedAndOnlyUnpinsDetected(t *testing.T) {
	dir := t.TempDir()
	wd, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(wd)
	all := config.TransportFallback{Entries: []config.TransportFallbackEntry{
		{SafeIPs: []string{"192.0.2.1"}, Domains: []string{"gateway.example.org"}},
		{SafeIPs: []string{"192.0.2.5"}, Domains: []string{"cdn.example.org"}},
	}}
	chosen := config.TransportFallback{Entries: []config.TransportFallbackEntry{{SafeIP: "192.0.2.5", Domains: []string{"cdn.example.org"}}}}
	current := config.TransportFallback{Entries: []config.TransportFallbackEntry{
		{SafeIP: "192.0.2.1", Domains: []string{"gateway.example.org"}},
		{SafeIP: "192.0.2.5", Domains: []string{"cdn.example.org"}},
	}}
	if !onlyUnpins(current, chosen) || onlyUnpins(chosen, current) || onlyUnpins(current, current) {
		t.Fatal("onlyUnpins misjudged")
	}
	now := time.Now()
	rememberTransportDirect(all, chosen, nil, now)
	direct := loadTransportDirect(now)
	if !direct["gateway.example.org"] || direct["cdn.example.org"] {
		t.Fatalf("direct = %v", direct)
	}
	if len(loadTransportDirect(now.Add(25*time.Hour))) != 0 {
		t.Fatal("stale direct decision kept")
	}
	kept, skipped := withoutDirect(current.Entries, direct)
	if len(kept) != 1 || kept[0].Domains[0] != "cdn.example.org" || len(skipped) != 1 {
		t.Fatalf("kept=%v skipped=%v", kept, skipped)
	}
	// Группа снова закреплена — запись о «обычном DNS» снимается.
	rememberTransportDirect(all, current, nil, now)
	if len(loadTransportDirect(now)) != 0 {
		t.Fatal("re-pinned group still marked direct")
	}
}
