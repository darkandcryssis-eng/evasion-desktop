package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fitting-1c/evasion/internal/control"
	"github.com/fitting-1c/evasion/internal/events"
	"github.com/fitting-1c/evasion/internal/rtctrack"
)

// muteStdout глушит вывод команд на время теста.
func muteStdout(t *testing.T) {
	t.Helper()
	devnull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	prev := os.Stdout
	os.Stdout = devnull
	t.Cleanup(func() { os.Stdout = prev; devnull.Close() })
}

func writeEvents(t *testing.T, path string, evs ...events.Event) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, e := range evs {
		b, _ := json.Marshal(e)
		f.Write(append(b, '\n'))
	}
}

func TestEventsCommandFiltersAndFormats(t *testing.T) {
	muteStdout(t)
	path := filepath.Join(t.TempDir(), "events.jsonl")
	now := time.Now()
	writeEvents(t, path,
		events.Event{At: now.Add(-time.Hour), Kind: events.KindClientHelloSeen, FlowID: 1, Attrs: map[string]any{"sni": "old.example"}},
		events.Event{At: now, Kind: events.KindStrategyApplied, FlowID: 2, Attrs: map[string]any{"sni": "discord.com", "b": 1, "a": 2}},
	)
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("not json\n\n")
	f.Close()
	ctx := context.Background()
	for _, args := range [][]string{
		{"-file", path},
		{"-file", path, "-format", "json", "-since", "10m"},
		{"-file", path, "-filter", "sni=discord.com"},
		{"-file", path, "-filter", "kind=strategy.applied"},
		{"-file", path, "-filter", "kind=nope"},
	} {
		if err := eventsCommand(ctx, args); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	for _, args := range [][]string{
		{"-file", path, "-filter", "nonsense"},
		{"-file", path, "-filter", "host=x"},
		{"-file", path, "extra"},
		{"-file", filepath.Join(t.TempDir(), "missing")},
		{"-bogus"},
	} {
		if err := eventsCommand(ctx, args); err == nil {
			t.Fatalf("%v: принято", args)
		}
	}

	tctx, cancel := context.WithTimeout(ctx, 600*time.Millisecond)
	defer cancel()
	go func() {
		time.Sleep(200 * time.Millisecond)
		writeEvents(t, path, events.Event{At: time.Now(), Kind: events.KindFlowReset, FlowID: 3})
	}()
	if err := eventsCommand(tctx, []string{"-file", path, "-tail"}); err != nil {
		t.Fatal(err)
	}
}

func TestEmitEventLineAndHelpers(t *testing.T) {
	var buf bytes.Buffer
	w := bufio.NewWriter(&buf)
	line, _ := json.Marshal(events.Event{At: time.Now(), Kind: events.KindFlowSettled, FlowID: 9, Attrs: map[string]any{"z": 1, "sni": "x"}})
	if err := emitEventLine(w, line, eventFilter{}, time.Time{}, "table"); err != nil {
		t.Fatal(err)
	}
	if err := emitEventLine(w, line, eventFilter{sni: "y"}, time.Time{}, "table"); err != nil {
		t.Fatal(err)
	}
	w.Flush()
	if !strings.Contains(buf.String(), "sni=x z=1") || strings.Count(buf.String(), "\n") != 1 {
		t.Fatalf("%q", buf.String())
	}
	if formatAttrs(nil) != "" || string(trimNewline([]byte("a\n"))) != "a" || string(trimNewline(nil)) != "" {
		t.Fatal("помощники")
	}
}

func TestStatusAndPortfolioCommands(t *testing.T) {
	muteStdout(t)
	dir := t.TempDir()
	st := control.Status{
		PlannedAt:     time.Now(),
		UpdatedAt:     time.Now(),
		Blackout:      true,
		TrialPermille: 50,
		Targets: []control.TargetStatus{
			{Baseline: control.BaselineStatus{Known: true, Successes: 3, Observations: 4, UpperPermille: 900}},
			{},
		},
		Portfolio: []control.HoldingStatus{{Collateral: true}},
	}
	if err := control.WriteStatusFile(filepath.Join(dir, statusFileName), st); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, args := range [][]string{{"-state-dir", dir}, {"-state-dir", dir, "-json"}} {
		if err := statusCommand(ctx, args); err != nil {
			t.Fatal(err)
		}
		if err := portfolioCommand(ctx, args); err != nil {
			t.Fatal(err)
		}
	}
	empty := t.TempDir()
	if err := control.WriteStatusFile(filepath.Join(empty, statusFileName), control.Status{}); err != nil {
		t.Fatal(err)
	}
	if err := portfolioCommand(ctx, []string{"-state-dir", empty}); err != nil {
		t.Fatal(err)
	}
	missing := t.TempDir()
	if err := statusCommand(ctx, []string{"-state-dir", missing}); err == nil || !strings.Contains(err.Error(), "не найдено") {
		t.Fatalf("нет файла: %v", err)
	}
	if err := portfolioCommand(ctx, []string{"-state-dir", missing}); err == nil {
		t.Fatal("portfolio без файла")
	}
	os.WriteFile(filepath.Join(missing, statusFileName), []byte("{"), 0o644)
	if _, err := readStatus(missing); err == nil {
		t.Fatal("битый файл")
	}
	if statusCommand(ctx, []string{"-bogus"}) == nil || portfolioCommand(ctx, []string{"-bogus"}) == nil {
		t.Fatal("битые флаги")
	}
	if short("") != "—" || short("abc") != "abc" || short(strings.Repeat("x", 20)) != strings.Repeat("x", 12) {
		t.Fatal("short")
	}
	if yesNo(true) != "да" || yesNo(false) != "нет" || baselineCell(control.BaselineStatus{}) != "—" {
		t.Fatal("ячейки")
	}
}

func TestRTCStatusCommand(t *testing.T) {
	muteStdout(t)
	t.Chdir(t.TempDir())
	ctx := context.Background()
	if err := statusCommand(ctx, []string{"--rtc", "-json"}); err != nil {
		t.Fatal(err)
	}
	if err := rtcStatusCommand(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if rtcStatusCommand(ctx, []string{"-bogus"}) == nil {
		t.Fatal("битые флаги")
	}
	printRTCStatus(os.Stdout, rtcStatusInfo{Count: 2, Entries: []rtcStatusEntry{
		{SNI: strings.Repeat("a", 60) + ".discord.media", AvgDwellMs: 1500, LastAt: time.Now()},
		{SNI: "x"},
	}})
	if truncate("abcdef", 4) != "abc…" || truncate("ab", 4) != "ab" {
		t.Fatal("truncate")
	}
}

func TestLiveObserverFeedsTracker(t *testing.T) {
	tr := rtctrack.NewTracker(time.Now)
	o := &liveObserver{rtc: tr}
	o.OnClientHelloSeen(1, "gateway.discord.gg", true)
	o.OnClientHelloSeen(2, "c-arn01.discord.media", false)
	o.OnClientHelloSeen(3, "youtube.com", false)
	o.OnStrategyApplied(1, "gateway.discord.gg", "s")
	o.OnStrategyFailed(1, "gateway.discord.gg", "s", "why")
	o.OnPassiveRetransmit(2, "c-arn01.discord.media", "1.2.3.4:443", "s")
	o.OnPassiveRetransmit(3, "youtube.com", "", "s")
	if tr.Len() != 2 {
		t.Fatalf("отслеживается %d пар", tr.Len())
	}
	if isTracked("media") || !isTracked("discord.com") {
		t.Fatal("isTracked")
	}
}

func TestForgetNetworkCommandRuns(t *testing.T) {
	muteStdout(t)
	t.Chdir(t.TempDir())
	ctx := context.Background()
	if forgetNetworkCommand(ctx, []string{"extra"}) == nil || forgetNetworkCommand(ctx, []string{"-bogus"}) == nil {
		t.Fatal("аргументы")
	}
	if err := os.MkdirAll(defaultStateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	keys := []string{networkFingerprint(), youtubeNetworkFingerprint()}
	doc := map[string]any{"version": 1, "networks": map[string]any{keys[0]: 1, keys[1]: 2, "other": 3}}
	b, _ := json.Marshal(doc)
	os.WriteFile(filepath.Join(defaultStateDir, "rotation.json"), b, 0o644)
	os.WriteFile(filepath.Join(defaultStateDir, "youtube-known-good.json"), []byte("{}"), 0o644)
	err := forgetNetworkCommand(ctx, []string{"-json"})
	if keys[0] == "" && keys[1] == "" {
		if err == nil {
			t.Fatal("сеть не определена, но команда прошла")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	left, _ := os.ReadFile(filepath.Join(defaultStateDir, "rotation.json"))
	if !strings.Contains(string(left), "other") || (keys[0] != "" && strings.Contains(string(left), `"`+keys[0]+`"`)) {
		t.Fatalf("осталось %s", left)
	}
	if err := forgetNetworkCommand(ctx, nil); err != nil {
		t.Fatal(err)
	}
}
