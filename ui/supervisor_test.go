package main

import (
	"os"
	"os/exec"
	"path/filepath"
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
	m.phase, m.ready = phaseStarting, make(chan struct{})
	m.markEngineStarted(interceptInfo{Filter: "test"})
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

func TestEngineReviveRetriesUntilReady(t *testing.T) {
	if os.Getenv("EVASION_TEST_REVIVE_EXIT") == "1" {
		return
	}
	m := newEngineManager()
	m.crashedAt = time.Now().Add(-reviveDelay)
	var attempts []time.Time
	for i := 0; i < reviveLimit; i++ {
		m.phase = phaseStarting
		m.ready, m.done = make(chan struct{}), make(chan struct{})
		cmd := exec.Command(os.Args[0], "-test.run=^TestEngineReviveRetriesUntilReady$")
		cmd.Env = append(os.Environ(), "EVASION_TEST_REVIVE_EXIT=1")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		cmd.Path = filepath.Join(t.TempDir(), "no-engine")
		m.wait(cmd, &sync.WaitGroup{})
		crashed, _, ok := m.crashInfo()
		if !ok || m.snapshot().Restarts != 0 {
			t.Fatalf("early exit %d: state = %+v, retry = %v", i+1, m.snapshot(), ok)
		}
		now := crashed.Add(reviveDelay)
		attempts = append(attempts, crashed)
		if retry, _, _ := reviveDecision(now, crashed, attempts); retry != (i+1 < reviveLimit) {
			t.Fatalf("early exit %d: retry = %v", i+1, retry)
		}
	}
}
