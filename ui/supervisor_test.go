package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestReviveDecision(t *testing.T) {
	now := time.Unix(100000, 0)
	if revive, wait, _ := reviveDecision(now, now.Add(-time.Second), nil); revive || !wait {
		t.Fatal("сразу после падения нужно подождать")
	}
	if revive, wait, _ := reviveDecision(now, now.Add(-reviveDelay), nil); !revive || wait {
		t.Fatal("после паузы движок нужно поднять")
	}
	hist := []time.Time{now.Add(-time.Minute), now.Add(-2 * time.Minute), now.Add(-3 * time.Minute)}
	if revive, wait, recent := reviveDecision(now, now.Add(-time.Minute), hist); revive || wait || len(recent) != 3 {
		t.Fatal("при трёх подъёмах за окно сторож должен остановиться")
	}
	old := []time.Time{now.Add(-reviveWindow - time.Second), now.Add(-time.Minute)}
	if revive, _, recent := reviveDecision(now, now.Add(-time.Minute), old); !revive || len(recent) != 1 {
		t.Fatal("старые подъёмы не должны учитываться")
	}
}

func TestEngineManagerCrashBookkeeping(t *testing.T) {
	m := newEngineManager()
	if _, _, ok := m.crashInfo(); ok {
		t.Fatal("остановленный движок не ждёт подъёма")
	}
	m.phase, m.crashedAt = phaseFailed, time.Now()
	if _, _, ok := m.crashInfo(); !ok {
		t.Fatal("упавший во время работы движок должен ждать подъёма")
	}
	m.noteRevived()
	if st := m.snapshot(); st.Restarts != 1 || st.Guard == "" {
		t.Fatalf("snapshot=%+v", st)
	}
	_ = m.stop()
	if _, _, ok := m.crashInfo(); ok {
		t.Fatal("ручная остановка отменяет автоподъём")
	}
	m.crashedAt = time.Now()
	m.giveUp("стоп")
	if _, _, ok := m.crashInfo(); ok || m.snapshot().Guard != "стоп" {
		t.Fatal("giveUp должен снимать ожидание")
	}
}

func TestEngineManagerReviveCrashBeforeReady(t *testing.T) {
	m := newEngineManager()
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("cmd", "/c", "exit 1")
	} else {
		cmd = exec.Command("sh", "-c", "exit 1")
	}
	if err := cmd.Start(); err != nil {
		t.Skipf("unable to launch helper command: %v", err)
	}
	m.phase = phaseStarting
	m.cmd = cmd
	m.done = make(chan struct{})
	m.ready = make(chan struct{})
	m.noteRevived()

	var readers sync.WaitGroup
	m.wait(cmd, nil, &readers)

	if _, _, ok := m.crashInfo(); !ok {
		t.Fatal("ранний выход во время автоподъёма должен оставлять движок в очереди сторожа")
	}
}

func TestEngineManagerStopBoundedOnStuckDone(t *testing.T) {
	oldStop, oldKill := engineStopTimeout, killWaitTimeout
	engineStopTimeout = 20 * time.Millisecond
	killWaitTimeout = 30 * time.Millisecond
	defer func() {
		engineStopTimeout, killWaitTimeout = oldStop, oldKill
	}()

	m := newEngineManager()
	m.phase = phaseRunning
	m.cmd = &exec.Cmd{}
	m.done = make(chan struct{})

	start := time.Now()
	err := m.stop()
	if err == nil {
		t.Fatal("ожидалась ошибка таймаута принудительной остановки")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("stop() не вернул управление вовремя: %v", time.Since(start))
	}
	if !m.active() {
		t.Fatal("слот движка должен оставаться занятым до закрытия done")
	}
	close(m.done)
}

func TestMacAssetURLAndAvailability(t *testing.T) {
	if got := macAssetURL("https://example.com/releases", "2.0.112"); got != "https://example.com/releases/download/v2.0.112/"+updateAssetMac {
		t.Fatalf("macAssetURL = %q", got)
	}
	if got := macAssetURL("https://example.com/releases", ""); got != "https://example.com/releases/latest/download/"+updateAssetMac {
		t.Fatalf("macAssetURL(empty) = %q", got)
	}

	var status int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(status)
	}))
	defer srv.Close()

	u := newUpdater()
	u.releases = srv.URL
	u.client = srv.Client()

	status = http.StatusNotFound
	if u.macAssetAvailable(context.Background(), "v2.0.112") {
		t.Fatal("expected false when macOS asset returns 404")
	}
	status = http.StatusOK
	if !u.macAssetAvailable(context.Background(), "v2.0.112") {
		t.Fatal("expected true when macOS asset returns 200")
	}
}
