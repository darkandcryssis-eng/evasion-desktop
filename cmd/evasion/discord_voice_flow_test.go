package main

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestVoiceFlowVerdicts(t *testing.T) {
	now := time.Unix(1000, 0)
	s := newVoiceFlowState(now)
	// Клиент шлёт звук, сервер молчит: один вердикт «мёртв» после срока.
	dead := 0
	for i := 0; i < 2000; i++ {
		now = now.Add(20 * time.Millisecond)
		switch s.packet(false, now) {
		case voiceFlowDead:
			dead++
			if at := now.Sub(time.Unix(1000, 0)); at < voiceFlowJudge {
				t.Fatalf("dead after %v", at)
			}
		case voiceFlowAlive:
			t.Fatal("silent flow judged alive")
		}
	}
	if dead != 1 {
		t.Fatalf("dead verdicts: %d, want 1", dead)
	}
	// Сервер заговорил: один вердикт «жив».
	alive := 0
	for i := 0; i < 200; i++ {
		now = now.Add(20 * time.Millisecond)
		if s.packet(i%2 == 0, now) == voiceFlowAlive {
			alive++
		}
	}
	if alive != 1 {
		t.Fatalf("alive verdicts: %d, want 1", alive)
	}
}

func TestVoiceFlowWithIdleClientIsNotJudged(t *testing.T) {
	now := time.Unix(1000, 0)
	s := newVoiceFlowState(now)
	for i := 0; i < 20; i++ {
		now = now.Add(5 * time.Second)
		if v := s.packet(false, now); v != voiceFlowUndecided {
			t.Fatalf("idle client flow judged %v", v)
		}
	}
}

// Сервер, который отвечает на первые limit запросов с каждого адреса и дальше
// молчит, кроме портов из open.
func voiceProbeServer(t *testing.T, limit int, open func(port int) bool) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	_ = pc.SetReadBuffer(1 << 20)
	t.Cleanup(func() { pc.Close() })
	go func() {
		seen := map[int]int{}
		buf := make([]byte, 256)
		for {
			n, from, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			seen[from.Port]++
			if n != 74 || (seen[from.Port] > limit && !open(from.Port)) {
				continue
			}
			reply := append([]byte(nil), buf[:n]...)
			binary.BigEndian.PutUint16(reply, 2)
			_, _ = pc.WriteToUDP(reply, from)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).AddrPort()
}

func TestVoiceProbeFindsRecipeWhoseFlowSurvives(t *testing.T) {
	probes := newVoiceProbes()
	good := func(port int) bool {
		recipe, _, ok := probes.outbound(uint16(port))
		return ok && recipe.name == "cover-stun"
	}
	results := probes.run(context.Background(), voiceProbeServer(t, 2, good))
	summary, best, outcome := voiceProbeVerdict(results)
	if outcome != voiceProbeFound || best != "cover-stun" {
		t.Fatalf("outcome %v best %q (%s)", outcome, best, summary)
	}
	if len(probes.ports) != 0 {
		t.Fatal("probe ports left registered")
	}
}

func TestVoiceProbeVerdictControls(t *testing.T) {
	all := []voiceProbeResult{{"cover", 5, 5}, {"plain", 5, 5}}
	if _, best, outcome := voiceProbeVerdict(all); outcome != voiceProbeAllPass || best != "" {
		t.Fatalf("plain passing: outcome %v best %q", outcome, best)
	}
	if _, _, outcome := voiceProbeVerdict([]voiceProbeResult{{"cover", 0, 0}, {"plain", 0, 0}}); outcome != voiceProbeNoReply {
		t.Fatalf("no replies: outcome %v", outcome)
	}
	if _, _, outcome := voiceProbeVerdict([]voiceProbeResult{{"cover", 2, 0}, {"plain", 2, 1}}); outcome != voiceProbeNone {
		t.Fatalf("every flow choked: outcome %v", outcome)
	}
}
