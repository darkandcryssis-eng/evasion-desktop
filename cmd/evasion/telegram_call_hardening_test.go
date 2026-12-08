package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/core"
)

func TestTelegramDispatchRetriesWithoutAnotherHandshake(t *testing.T) {
	fallback := newTelegramCallTunnel(t.Context(), nil, nil)
	fallback.supported = true
	type attempt struct {
		deadline time.Time
		profile  string
		retry    bool
	}
	attempts := make(chan attempt, 2)
	firstProfile, _ := fallback.warpAttempt()
	fallback.openTunnel = func(ctx context.Context, _ map[string]struct{}) (tgUDPTunnel, error) {
		deadline, _ := ctx.Deadline()
		profile, retry := fallback.warpAttempt()
		attempts <- attempt{deadline, profile.Name, retry}
		if !retry {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return nil, errors.New("unavailable")
	}
	defer fallback.Close()
	engine := newTelegramCallEngine(nil, newTelegramReflectorTracker())
	pkt := buildUDPPacketIPv4(t, "91.108.16.100", 54321, 599, make([]byte, 32))
	before := time.Now()
	for range telegramReflectorBurst {
		if _, ok := dispatchTelegramCall(pkt, engine, fallback, func(capture.Packet) error { return nil }, slog.New(slog.DiscardHandler)); !ok {
			t.Fatal("legacy handshake did not dispatch")
		}
	}
	select {
	case first := <-attempts:
		latest := before.Add(telegramCallWARPStartupBudget - telegramCallWARPStartupRetryWait)
		if !first.deadline.After(before) || !first.deadline.Before(latest) {
			t.Fatalf("first attempt deadline %v leaves no time for a second profile", first.deadline.Sub(before))
		}
	case <-time.After(time.Second):
		t.Fatal("no initial activation")
	}
	select {
	case retry := <-attempts:
		if !retry.retry || retry.profile == firstProfile.Name {
			t.Fatal("retry did not request a different profile and discovery order")
		}
		if !time.Now().Before(retry.deadline) || retry.deadline.Sub(before) >= 20*time.Second {
			t.Fatalf("retry deadline %v is outside the call window", retry.deadline.Sub(before))
		}
	case <-time.After(telegramCallWARPStartupBudget):
		t.Fatal("failed activation did not retry without another packet")
	}
}

type fixedTelegramUDPTunnel struct {
	fakeUDPTunnel
	pc net.PacketConn
}

func (t *fixedTelegramUDPTunnel) ListenUDP(bool) (net.PacketConn, error) { return t.pc, nil }

type stalledTelegramWrite struct {
	*fakePacketConn
	deadline time.Time
}

func (p *stalledTelegramWrite) SetWriteDeadline(deadline time.Time) error {
	p.deadline = deadline
	return nil
}

func (p *stalledTelegramWrite) WriteTo(_ []byte, _ net.Addr) (int, error) {
	if p.deadline.IsZero() {
		<-p.inCh
	} else {
		timer := time.NewTimer(time.Until(p.deadline))
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-p.inCh:
		}
	}
	return 0, context.DeadlineExceeded
}

func TestTelegramRelayStalledWriteReleasesUnrelatedUDP(t *testing.T) {
	pc := &stalledTelegramWrite{fakePacketConn: newFakePacketConn()}
	handle := newFakeTunnelHandle()
	fallback := newTelegramCallTunnel(t.Context(), nil, nil)
	fallback.supported = true
	fallback.openTunnel = func(context.Context, map[string]struct{}) (tgUDPTunnel, error) {
		return &fixedTelegramUDPTunnel{pc: pc}, nil
	}
	fallback.openHandle = func(string) (tgTunnelConn, error) { return handle, nil }
	defer fallback.Close()
	fallback.NotifyUnanswered()
	call := buildUDPPacketIPv4(t, "91.108.16.100", 54321, 599, make([]byte, 32))
	other := buildUDPPacketIPv4(t, "8.8.4.4", 61000, 5000, []byte("unrelated UDP"))
	handle.recvCh <- call
	handle.recvCh <- other
	for _, pkt := range []capture.Packet{call, other} {
		select {
		case got := <-handle.sendCh:
			if !bytes.Equal(got.Data, pkt.Data) {
				t.Fatal("direct pass-through changed the packet")
			}
		case <-time.After(700 * time.Millisecond):
			t.Fatal("blocked WARP write held the capture loop")
		}
	}
}

type telegramReinjectionFailure struct {
	*fakeTunnelHandle
}

func (h telegramReinjectionFailure) Send(pkt capture.Packet) error {
	if pkt.Dir == core.DirectionInbound {
		return errors.New("reinjection failed")
	}
	return h.fakeTunnelHandle.Send(pkt)
}

func TestTelegramRelayDoesNotCreditFailedReinjection(t *testing.T) {
	pc := newFakePacketConn()
	handle := telegramReinjectionFailure{newFakeTunnelHandle()}
	fallback := newTelegramCallTunnel(t.Context(), nil, nil)
	fallback.supported = true
	fallback.profileSaved = ""
	fallback.openTunnel = func(context.Context, map[string]struct{}) (tgUDPTunnel, error) {
		return &fixedTelegramUDPTunnel{pc: pc}, nil
	}
	fallback.openHandle = func(string) (tgTunnelConn, error) { return handle, nil }
	defer fallback.Close()
	fallback.NotifyUnanswered()
	handle.recvCh <- buildUDPPacketIPv4(t, "91.108.16.100", 54321, 599, make([]byte, 32))
	handle.recvCh <- buildUDPPacketIPv4(t, "8.8.4.4", 61000, 5000, []byte("other"))
	select {
	case <-handle.sendCh:
	case <-time.After(time.Second):
		t.Fatal("capture loop did not start")
	}
	pc.inCh <- struct {
		data []byte
		addr net.Addr
	}{[]byte("relay reply"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("91.108.16.100:599"))}
	deadline := time.Now().Add(time.Second)
	for fallback.Stats().SendErrors == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	stats := fallback.Stats()
	fallback.mu.Lock()
	saved := fallback.profileSaved
	fallback.mu.Unlock()
	if stats.SendErrors != 1 || stats.Received != 0 || saved != "" {
		t.Fatalf("failed reinjection credited as delivery: %+v, profile %q", stats, saved)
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
	for range telegramCallWARPTrigger {
		if _, ok := engine.BuildDecoys(sibling); !ok {
			t.Fatal("same-socket probe did not match")
		}
	}
	if engine.Stats().FlowUnanswered {
		t.Fatal("same-socket probes would reroute the working direct TURN allocation")
	}
}

type telegramReaderRetirement struct {
	*fakePacketConn
	started chan struct{}
	release chan struct{}
}

func (p *telegramReaderRetirement) ReadFrom(b []byte) (int, net.Addr, error) {
	close(p.started)
	n, addr, err := p.fakePacketConn.ReadFrom(b)
	<-p.release
	return n, addr, err
}

func TestTelegramRelayJoinsReadersBeforeSlotGoesIdle(t *testing.T) {
	pc := &telegramReaderRetirement{fakePacketConn: newFakePacketConn(), started: make(chan struct{}), release: make(chan struct{})}
	handle := newFakeTunnelHandle()
	fallback := newTelegramCallTunnel(t.Context(), nil, nil)
	fallback.supported = true
	fallback.openTunnel = func(context.Context, map[string]struct{}) (tgUDPTunnel, error) {
		return &fixedTelegramUDPTunnel{pc: pc}, nil
	}
	fallback.openHandle = func(string) (tgTunnelConn, error) { return handle, nil }
	defer fallback.Close()
	defer close(pc.release)
	fallback.NotifyUnanswered()
	handle.recvCh <- buildUDPPacketIPv4(t, "91.108.16.100", 54321, 599, make([]byte, 32))
	select {
	case <-pc.started:
	case <-time.After(time.Second):
		t.Fatal("relay socket reader did not start")
	}
	_ = handle.Close()
	deadline := time.Now().Add(time.Second)
	for fallback.Stats().Sockets != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if stats := fallback.Stats(); stats.Sockets != 0 || !stats.Active {
		t.Fatalf("capture slot should stay active while its reader exits: %+v", stats)
	}
}
