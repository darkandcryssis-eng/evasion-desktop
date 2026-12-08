package main

import (
	"log/slog"
	"testing"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
)

func TestTelegramDispatchSendsDecoysLocally(t *testing.T) {
	engine := newTelegramCallEngine(nil, newTelegramReflectorTracker())
	pkt := buildUDPPacketIPv4(t, "91.108.16.100", 54321, 599, make([]byte, 32))
	sent := 0
	for range telegramReflectorBurst {
		if _, ok := dispatchTelegramCall(pkt, engine, func(capture.Packet) error { sent++; return nil }, slog.New(slog.DiscardHandler)); !ok {
			t.Fatal("legacy handshake did not dispatch")
		}
	}
	if sent < telegramReflectorBurst {
		t.Fatalf("sent %d packets, want at least the originals", sent)
	}
}

func TestTelegramCallPreservesActiveNonReflectorTURN(t *testing.T) {
	engine := newTelegramCallEngine(nil, newTelegramReflectorTracker())
	now := time.Now()
	engine.now = func() time.Time { return now }
	allocate := buildUDPPacketIPv4(t, "149.154.167.50", 54321, 3478, stunPayload(0x0003, 48))
	if _, ok := engine.BuildDecoys(allocate); !ok {
		t.Fatal("TURN allocation did not match")
	}
	reply := buildInboundUDPPacketIPv4(t, "149.154.167.50", 3478, 54321, stunPayload(0x0103, 32))
	if !engine.ObserveInbound(reply) {
		t.Fatal("TURN allocation reply did not match")
	}
	// An active TURN channel carries server media outside the capture filter.
	now = now.Add(15 * time.Second)
	refresh := buildUDPPacketIPv4(t, "149.154.167.50", 54321, 3478, stunPayload(0x0004, 24))
	if _, ok := engine.BuildDecoys(refresh); !ok {
		t.Fatal("TURN refresh did not match")
	}
	sibling := buildUDPPacketIPv4(t, "149.154.167.51", 54321, 3478, stunPayload(0x0001, 20))
	for range telegramCallUnansweredTrigger {
		if _, ok := engine.BuildDecoys(sibling); !ok {
			t.Fatal("same-socket probe did not match")
		}
	}
	if engine.Stats().FlowUnanswered {
		t.Fatal("same-socket probes would reroute the working direct TURN allocation")
	}
}
