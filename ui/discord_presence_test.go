package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type pipeConn struct{ net.Conn }

// fakeDiscord — сервер IPC Discord на одном конце net.Pipe: отвечает READY на
// рукопожатие и эхом на команды, складывая принятые активности.
type fakeDiscord struct {
	mu         sync.Mutex
	clientIDs  []string
	activities []json.RawMessage
	dials      int
	pingFirst  bool
	rejectID   bool
}

func (f *fakeDiscord) dial() (discordIPCConn, error) {
	client, server := net.Pipe()
	f.mu.Lock()
	f.dials++
	f.mu.Unlock()
	go f.serve(server)
	return pipeConn{client}, nil
}

func (f *fakeDiscord) serve(c net.Conn) {
	defer c.Close()
	for {
		op, body, err := readDiscordFrame(c)
		if err != nil {
			return
		}
		switch op {
		case discordOpHandshake:
			var h struct {
				ClientID string `json:"client_id"`
			}
			_ = json.Unmarshal(body, &h)
			f.mu.Lock()
			f.clientIDs = append(f.clientIDs, h.ClientID)
			ping, reject := f.pingFirst, f.rejectID
			f.mu.Unlock()
			if reject {
				_ = writeDiscordFrame(c, discordOpClose, map[string]any{"code": 4000, "message": "Invalid Client ID"})
				return
			}
			if ping {
				_ = writeDiscordFrame(c, discordOpPing, map[string]any{"n": 1})
				if op, _, err := readDiscordFrame(c); err != nil || op != discordOpPong {
					return
				}
			}
			_ = writeDiscordFrame(c, discordOpFrame, map[string]any{"cmd": "DISPATCH", "evt": "READY"})
		case discordOpFrame:
			var m struct {
				Cmd   string `json:"cmd"`
				Nonce string `json:"nonce"`
				Args  struct {
					PID      int             `json:"pid"`
					Activity json.RawMessage `json:"activity"`
				} `json:"args"`
			}
			_ = json.Unmarshal(body, &m)
			f.mu.Lock()
			f.activities = append(f.activities, m.Args.Activity)
			f.mu.Unlock()
			_ = writeDiscordFrame(c, discordOpFrame, map[string]any{"cmd": m.Cmd, "nonce": m.Nonce})
		}
	}
}

func (f *fakeDiscord) snapshot() (int, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.activities))
	for i, a := range f.activities {
		out[i] = string(a)
	}
	return f.dials, out
}

func testPresence(t *testing.T, f *fakeDiscord) *discordPresence {
	p := newDiscordPresence(t.TempDir())
	p.dial = f.dial
	return p
}

func TestEvasionActivityPayload(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	b, err := json.Marshal(evasionActivity(start))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"details":"Активно","type":0,"timestamps":{"start":1800000000},"assets":{"large_image":"evasion-icon","large_text":"Evasion"}}`
	if string(b) != want {
		t.Fatalf("activity = %s\nwant %s", b, want)
	}
	if discordPresenceClientID != "1579890672222081146" {
		t.Fatalf("client id = %s", discordPresenceClientID)
	}
}

func TestDiscordPresenceShowsRefreshesAndClears(t *testing.T) {
	f := &fakeDiscord{pingFirst: true}
	p := testPresence(t, f)
	now := time.Now()
	act := evasionActivity(now)
	if err := p.sync(act, now); err != nil {
		t.Fatal(err)
	}
	if err := p.sync(evasionActivity(now), now.Add(10*time.Second)); err != nil {
		t.Fatal(err)
	}
	if dials, acts := f.snapshot(); dials != 1 || len(acts) != 1 {
		t.Fatalf("повтор того же статуса: dials=%d acts=%v", dials, acts)
	}
	if err := p.sync(act, now.Add(discordPresenceRefresh+time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := p.sync(nil, now.Add(2*discordPresenceRefresh)); err != nil {
		t.Fatal(err)
	}
	dials, acts := f.snapshot()
	if dials != 1 || len(acts) != 3 || acts[2] != "null" {
		t.Fatalf("dials=%d acts=%v", dials, acts)
	}
	if p.conn != nil {
		t.Fatal("после снятия статуса соединение должно закрыться")
	}
	if err := p.sync(nil, now); err != nil || f.dials != 1 {
		t.Fatalf("без статуса Discord не трогаем: err=%v dials=%d", err, f.dials)
	}
	if f.clientIDs[0] != discordPresenceClientID {
		t.Fatalf("client id = %q", f.clientIDs[0])
	}
}

func TestDiscordPresenceReconnectsAfterDiscordRestart(t *testing.T) {
	f := &fakeDiscord{}
	p := testPresence(t, f)
	now := time.Now()
	if err := p.sync(evasionActivity(now), now); err != nil {
		t.Fatal(err)
	}
	_ = p.conn.Close() // Discord закрыл канал.
	if err := p.sync(evasionActivity(now), now.Add(2*discordPresenceRefresh)); err == nil {
		t.Fatal("запись в закрытый канал должна вернуть ошибку")
	}
	if err := p.sync(evasionActivity(now), now.Add(2*discordPresenceRefresh)); err != nil {
		t.Fatal(err)
	}
	if dials, acts := f.snapshot(); dials != 2 || len(acts) != 2 {
		t.Fatalf("dials=%d acts=%v", dials, acts)
	}
}

func TestDiscordPresenceDiscordMissingOrRejects(t *testing.T) {
	p := newDiscordPresence(t.TempDir())
	p.dial = func() (discordIPCConn, error) { return nil, errDiscordIPCUnavailable }
	if err := p.sync(evasionActivity(time.Now()), time.Now()); !errors.Is(err, errDiscordIPCUnavailable) {
		t.Fatalf("err = %v", err)
	}
	f := &fakeDiscord{rejectID: true}
	p.dial = f.dial
	if err := p.sync(evasionActivity(time.Now()), time.Now()); err == nil || p.conn != nil {
		t.Fatalf("неверный Client ID: err=%v conn=%v", err, p.conn)
	}
}

func TestDiscordPresenceSetting(t *testing.T) {
	dir := t.TempDir()
	p := newDiscordPresence(dir)
	if p.isEnabled() {
		t.Fatal("статус в Discord должен быть выключен по умолчанию (opt-in)")
	}
	if err := p.setEnabled(true); err != nil {
		t.Fatal(err)
	}
	if !newDiscordPresence(dir).isEnabled() {
		t.Fatal("включённый статус должен сохраниться")
	}
	if err := p.setEnabled(false); err != nil {
		t.Fatal(err)
	}
	if newDiscordPresence(dir).isEnabled() {
		t.Fatal("выключенный статус должен сохраниться")
	}
	if err := os.WriteFile(filepath.Join(dir, "discord-presence.json"), []byte("{broken"), 0o644); err != nil {
		t.Fatal(err)
	}
	if newDiscordPresence(dir).isEnabled() {
		t.Fatal("повреждённый файл — значение по умолчанию (выключено)")
	}
}

func TestDiscordPresenceRunFollowsToggleAndEngine(t *testing.T) {
	f := &fakeDiscord{}
	p := testPresence(t, f)
	var mu sync.Mutex
	running := true
	desired := func() *discordActivity {
		mu.Lock()
		defer mu.Unlock()
		if !running {
			return nil
		}
		return evasionActivity(time.Unix(1_800_000_000, 0))
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); p.run(ctx, desired, nil) }()
	waitActs := func(n int) []string {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if _, acts := f.snapshot(); len(acts) >= n {
				return acts
			}
			time.Sleep(10 * time.Millisecond)
		}
		_, acts := f.snapshot()
		t.Fatalf("ждали %d статусов, есть %v", n, acts)
		return nil
	}
	time.Sleep(50 * time.Millisecond)
	if dials, acts := f.snapshot(); dials != 0 || len(acts) != 0 {
		t.Fatalf("выключенный по умолчанию статус не должен подключаться к Discord: dials=%d acts=%v", dials, acts)
	}
	if err := p.setEnabled(true); err != nil {
		t.Fatal(err)
	}
	waitActs(1)
	if err := p.setEnabled(false); err != nil {
		t.Fatal(err)
	}
	if acts := waitActs(2); acts[1] != "null" {
		t.Fatalf("выключатель должен снять статус: %v", acts)
	}
	if err := p.setEnabled(true); err != nil {
		t.Fatal(err)
	}
	waitActs(3)
	cancel()
	<-done
	if acts := waitActs(4); acts[3] != "null" {
		t.Fatalf("при выходе статус снимается: %v", acts)
	}
	mu.Lock()
	running = false
	mu.Unlock()
}

func TestPresenceActivityOnlyWhileBypassing(t *testing.T) {
	a := &App{engine: newEngineManager()}
	if a.presenceActivity() != nil {
		t.Fatal("движок остановлен — статуса нет")
	}
	a.engine.mu.Lock()
	a.engine.phase, a.engine.startedAt = phaseRunning, time.Unix(1_800_000_000, 0)
	a.engine.opts = StartOptions{Observe: true}
	a.engine.mu.Unlock()
	if a.presenceActivity() != nil {
		t.Fatal("режим наблюдения не обходит блокировки")
	}
	a.engine.mu.Lock()
	a.engine.opts.Observe = false
	a.engine.mu.Unlock()
	act := a.presenceActivity()
	if act == nil || act.Timestamps == nil || act.Timestamps.Start != 1_800_000_000 {
		t.Fatalf("activity = %+v", act)
	}
	if !freshTopKeep[discordPresenceFile] {
		t.Fatal("выбор «Статус в Discord» должен переживать обновление")
	}
}
