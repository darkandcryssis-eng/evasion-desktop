package main

import (
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestEngineIPCReadiness(t *testing.T) {
	m := newEngineManager()
	m.phase = phaseStarting
	m.ready = make(chan struct{})
	read := func(s string) { m.readStdout(strings.NewReader(s)) }
	read(`{"version":7,"type":"interception_ready","info":{"filter":"unsupported"}}
{"version":null,"filter":"not legacy"}
{"msg":"unrelated log"}
{"version":1,"type":"future_event","info":{"filter":"unknown"}}
{"version":1,"type":"connectivity_ready"}`)
	if m.snapshot().Phase != phaseStarting || m.isVerifiedReady() {
		t.Fatal("unrecognized or out-of-order messages changed readiness")
	}
	m.consumeLogLine(`{"msg":"interception_ready","version":1,"info":{"filter":"log"}}`)
	if m.snapshot().Phase != phaseStarting {
		t.Fatal("diagnostic log changed readiness")
	}
	read(`{"version":1,"type":"interception_ready","info":{"filter":"tcp","quic_mode":"block","discord_proxy":"127.0.0.1:17657","discord_proxy_force":true,"overrides":[{"group":"video","strategy_id":"split"}]}}`)
	state := m.snapshot()
	if state.Phase != phaseRunning || state.Filter != "tcp" || state.QuicMode != "block" ||
		len(state.Strategies) != 1 || state.Strategies[0] != (GroupStrategy{Group: "video", Strategy: "split"}) {
		t.Fatalf("unexpected startup state: %+v", state)
	}
	if addr, force := m.discordProxyAddress(); addr != "127.0.0.1:17657" || !force {
		t.Fatalf("Discord proxy = %q, forced = %t", addr, force)
	}
	if m.isVerifiedReady() {
		t.Fatal("driver event alone confirmed readiness")
	}
	read(`{"version":1,"type":"connectivity_ready"}`)
	if !m.isVerifiedReady() {
		t.Fatal("both typed readiness events did not confirm readiness")
	}
}

func TestLegacyEngineCannotConfirmUpdate(t *testing.T) {
	m := newEngineManager()
	m.phase = phaseStarting
	m.ready = make(chan struct{})
	m.readStdout(strings.NewReader("{\n \"filter\": \"tcp\"\n}\n" + `{"version":1,"type":"connectivity_ready"}`))
	if m.snapshot().Phase != phaseRunning || m.isVerifiedReady() {
		t.Fatal("legacy startup must work without confirming an update")
	}
}

func TestTakeExpiredStartup(t *testing.T) {
	started := time.Now()
	m := newEngineManager()
	m.cmd, m.phase, m.startedAt = &exec.Cmd{}, phaseStarting, started
	m.ready = make(chan struct{})
	if got := m.takeExpiredStartup(started.Add(readyTimeout - time.Millisecond)); got != nil {
		t.Fatal("healthy startup grace period was interrupted")
	}
	if got := m.takeExpiredStartup(started.Add(readyTimeout)); got != m.cmd || m.snapshot().Phase != phaseStopping || !m.startupTimedOut {
		t.Fatal("stalled startup was not selected for termination")
	}
	m.readStdout(strings.NewReader(`{"version":1,"type":"interception_ready","info":{"filter":"tcp"}}`))
	if m.snapshot().Phase != phaseStopping || m.takeExpiredStartup(started.Add(2*readyTimeout)) != nil {
		t.Fatal("timed-out startup was accepted or selected twice")
	}
}
