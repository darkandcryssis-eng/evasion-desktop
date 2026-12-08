package main

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/discordvoice"
	"github.com/fitting-1c/evasion/internal/packet"
)

func voiceLocalWait(t *testing.T, l *voiceLocal, server netip.AddrPort) (voiceLocalMode, netip.Addr, string) {
	t.Helper()
	var notes string
	for i := 0; i < 200; i++ {
		mode, ext, note := l.decide(server, time.Now())
		notes += note
		if mode != voiceLocalUnknown {
			return mode, ext, notes
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("scout never finished")
	return 0, netip.Addr{}, ""
}

func TestVoiceLocalAnswersOnlyWhenNATKeepsPort(t *testing.T) {
	server := netip.MustParseAddrPort("104.29.136.225:19300")
	ext := netip.MustParseAddr("203.0.113.9")
	for _, tc := range []struct {
		name    string
		extPort uint16
		err     error
		want    voiceLocalMode
	}{
		{"port kept", 40000, nil, voiceLocalAnswer},
		{"port changed", 40001, nil, voiceLocalDirect},
		{"scout failed", 0, errors.New("no reply"), voiceLocalDirect},
	} {
		l := newVoiceLocal(context.Background(), newVoiceProbes())
		calls := 0
		l.scout = func(context.Context, netip.AddrPort) (netip.Addr, uint16, uint16, error) {
			calls++
			return ext, tc.extPort, 40000, tc.err
		}
		mode, got, note := voiceLocalWait(t, l, server)
		if mode != tc.want || note == "" || (mode == voiceLocalAnswer && got != ext) {
			t.Fatalf("%s: mode %v ext %v note %q", tc.name, mode, got, note)
		}
		if l.decide(server, time.Now()); calls != 1 {
			t.Fatalf("%s: scouted %d times", tc.name, calls)
		}
	}
}

func TestVoiceLocalAnswerReplacesRequest(t *testing.T) {
	inward := voiceInward
	voiceInward = func(any) (any, bool) { return "inward", true }
	defer func() { voiceInward = inward }()

	pkt := udpDiscoveryPacket(t)
	request, _, _ := voiceUDPPayload(pkt)
	server, clientPort, ok := voiceDiscoveryRequest(pkt)
	if !ok {
		t.Fatal("request not recognised")
	}
	l := newVoiceLocal(context.Background(), newVoiceProbes())
	ext := netip.MustParseAddr("203.0.113.9")
	now := time.Now()
	out, ok := l.answer(pkt, server, clientPort, ext, now)
	if !ok || len(out) != voiceLocalCovers+1 {
		t.Fatalf("first answer: %d packets ok=%v", len(out), ok)
	}
	for _, p := range out[:voiceLocalCovers] {
		payload, _, _ := voiceUDPPayload(p)
		if p.Dir != core.DirectionOutbound || discordvoice.IsIPDiscovery(payload) {
			t.Fatal("discovery request leaked to the wire")
		}
	}
	reply := out[len(out)-1]
	if reply.Dir != core.DirectionInbound || reply.Reinject != "inward" {
		t.Fatalf("reply dir %v reinject %v", reply.Dir, reply.Reinject)
	}
	payload, _, _ := voiceUDPPayload(reply)
	gotExt, gotPort, ok := discordvoice.ParseDiscoveryReply(payload)
	if !ok || gotExt != ext || gotPort != clientPort || string(payload[4:8]) != string(request[4:8]) {
		t.Fatalf("reply %v:%d ok=%v", gotExt, gotPort, ok)
	}
	d, _ := packet.Dissect(reply.Data)
	u, _ := d.UDP(reply.Data)
	if u.SrcPort() != server.Port() || u.DstPort() != clientPort || packetSrcIP(reply.Data, d) != server.Addr() {
		t.Fatal("reply does not come from the voice server address")
	}
	// Повтор запроса того же потока: NAT уже открыт, наружу ничего не идёт.
	if out, ok := l.answer(pkt, server, clientPort, ext, now.Add(time.Second)); !ok || len(out) != 1 {
		t.Fatalf("repeat answer: %d packets", len(out))
	}
	l.mode, l.at = voiceLocalAnswer, now
	if !l.disable() || l.disable() {
		t.Fatal("disable reports the switch once")
	}
	if mode, _, _ := l.decide(server, now); mode != voiceLocalDirect {
		t.Fatalf("disabled local answer still decides %v", mode)
	}
}
