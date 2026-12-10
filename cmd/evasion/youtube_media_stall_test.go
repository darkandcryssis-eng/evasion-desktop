package main

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/packet"
	"github.com/fitting-1c/evasion/internal/proxy"
)

func TestYouTubeMediaStallNeedsTwoRecentFlows(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name  string
		bytes int
		flags uint8
		delay time.Duration
		want  bool
	}{
		{"idle at 16 KiB", 16 << 10, 0, youtubeMediaIdle, true},
		{"reset at 16 KiB", 16 << 10, packet.FlagRST, 0, true},
		{"still progressing", 16 << 10, 0, youtubeMediaIdle - time.Second, false},
		{"idle preload", 4 << 10, 0, youtubeMediaIdle, false},
		{"short handshake", youtubeMediaMinBytes - 1, packet.FlagRST, youtubeMediaIdle, false},
		{"no payload", 0, 0, youtubeMediaWindow, false},
		{"healthy", youtubeMediaMaxBytes, packet.FlagRST, youtubeMediaIdle, false},
		{"clean close", 16 << 10, packet.FlagFIN, youtubeMediaIdle, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := recoveryFixture(t)
			s := &a.p.mediaStalls
			s.enabled = true
			for i := range 2 {
				rstWake := s.inbound(testMediaFlow(t, s, uint16(50000+i), now), 100, tc.bytes, tc.flags, now)
				idleWake := s.sweep(now.Add(tc.delay))
				if (rstWake || idleWake) != (tc.want && i == 1) {
					t.Fatal("unexpected wake result", i, rstWake, idleWake)
				}
				if i == 0 {
					if _, stalls := a.p.takeMediaStalls(now.Add(tc.delay)); stalls != 0 {
						t.Fatal("one flow triggered recovery")
					}
				}
			}
			host, stalls := a.p.takeMediaStalls(now.Add(tc.delay))
			if (stalls == 2 && host == a.p.media) != tc.want {
				t.Fatalf("confirmed stalls = %d (%q), want confirmation %v", stalls, host, tc.want)
			}
			if _, stalls := a.p.takeMediaStalls(now.Add(tc.delay)); stalls != 0 {
				t.Fatal("confirmation was counted twice")
			}
		})
	}
}

func TestYouTubeMediaStallCountsUniqueTCPBytes(t *testing.T) {
	now := time.Now()
	f := youtubeMediaFlow{}
	start := ^uint32(0) - 999
	f.add(start+1000, 1000, now)
	f.add(start+3000, 1000, now)
	f.add(start, 3000, now)
	f.add(start+4000, 1000, now)
	f.add(start-1000, 500, now)
	f.add(start+500, 2000, now.Add(time.Second))
	if f.bytes != 5500 || f.progress != now || len(f.ranges) != 2 {
		t.Fatalf("wrong byte coverage or retransmit counted as progress: %+v", f)
	}
}

func TestYouTubeMediaStallDiscardsStaleEvidence(t *testing.T) {
	now := time.Now()
	for _, reset := range []string{"time window", "quiet interval", "profile change", "network change"} {
		t.Run(reset, func(t *testing.T) {
			a, _ := recoveryFixture(t)
			s := &a.p.mediaStalls
			s.enabled = true
			k := testMediaFlow(t, s, 50000, now)
			s.inbound(k, 100, 16<<10, packet.FlagRST, now)
			pending := testMediaFlow(t, s, 50001, now)
			s.inbound(pending, 100, 16<<10, 0, now)
			next := now.Add(time.Second)
			switch reset {
			case "time window":
				next = now.Add(youtubeMediaWindow + youtubeMediaIdle)
				// End this flow before the window expires; only its RST counts.
				s.inbound(pending, 0, 0, packet.FlagFIN, now)
			case "quiet interval":
				t.Cleanup(func() { youtubeFlakyQuiet.Store(0) })
				youtubeFlakyQuiet.Store(now.Add(youtubeFlakyQuietFor).Unix())
				next = now.Add(youtubeFlakyQuietFor + time.Second)
			case "profile change":
				a.p.set("split-sld")
			case "network change":
				a.resetNetwork("new network", true)
			}
			s.sweep(next)
			if len(s.flows) != 0 {
				t.Fatal("pre-reset flow is still tracked")
			}
			k = testMediaFlow(t, s, 50002, next)
			if s.inbound(k, 100, 16<<10, packet.FlagRST, next) {
				t.Fatal("stale evidence triggered recovery")
			}
			if _, stalls := a.p.takeMediaStalls(next); stalls != 0 {
				t.Fatal("stale evidence was confirmed")
			}
		})
	}
}

func testMediaFlow(t *testing.T, s *youtubeMediaStalls, port uint16, now time.Time) youtubeMediaKey {
	t.Helper()
	key := youtubeMediaKey{netip.MustParseAddrPort("192.0.2.1:443"), port}
	s.register(proxy.ConnMeta{LocalPort: port, Host: key.remote.Addr().String(), Port: key.remote.Port(), SNI: "rr1---example.googlevideo.com"}, now)
	if s.flows[key] == nil {
		t.Fatal("flow not registered")
	}
	return key
}

func TestYouTubeMediaObserverWakesRecoveryForLiveMediaOnly(t *testing.T) {
	a, _ := recoveryFixture(t)
	p := a.p
	p.mediaStalls.enabled = true
	p.lastWake = time.Now()
	for _, tc := range []struct {
		ipv6   bool
		host   string
		port   uint16
		sni    string
		leased bool
	}{
		{false, "192.0.2.1", 50000, p.media, true},
		{false, "192.0.2.1", 50001, "www.youtube.com", false},
		{false, "192.0.2.42", 50002, p.media, false}, // unrelated source address
		{false, "192.0.2.1", 50003, p.media, false},
		{true, "2001:db8::1", 50004, p.media, false},
	} {
		if tc.leased {
			p.leases[youtubeLease{tc.port, tc.host, 443}] = "active"
		}
		p.Select(proxy.ConnMeta{IsClientHello: true, Host: tc.host, Port: 443, LocalPort: tc.port, SNI: tc.sni})
		data := rotationClientHelloPacket(t, tc.ipv6, make([]byte, 16<<10))
		d, _ := packet.Dissect(data)
		h, _ := d.TCP(data)
		h.SetSrcPort(443)
		h.SetDstPort(tc.port)
		h.SetFlags(packet.FlagRST)
		p.observeMediaPacket(capture.Packet{Data: data, Dir: core.DirectionInbound})
		if tc.port != 50004 && len(p.wake) != 0 {
			t.Fatalf("flow on port %d woke recovery early", tc.port)
		}
	}
	select {
	case <-p.wake:
	default:
		t.Fatal("second stalled media flow did not wake recovery")
	}
}

func TestYouTubeMediaStallOverridesHealthyHandshakes(t *testing.T) {
	for _, alternate := range []bool{true, false} {
		a, _ := recoveryFixture(t)
		now := time.Now()
		for range 2 {
			a.p.mediaStalls.record(a.p.media, now)
		}
		a.measure = func(_ context.Context, name string, _ bool) []youtubeCheck {
			return goodYouTubeChecks(name == "active" || (alternate && name == "split-sld"))
		}
		a.route = func(bool) {}
		a.round(t.Context())
		if !a.mediaStallUntil["current"].After(now) {
			t.Fatal("stalled profile was not put on cooldown")
		}
		if alternate {
			if a.p.current() != "split-sld" || a.state.Phase != "recovered" {
				t.Fatalf("healthy alternative was not committed: %+v", a.state)
			}
		} else {
			for range 4 {
				a.round(t.Context())
			}
			if !a.fallback || a.p.current() != "current" {
				t.Fatalf("healthy handshake probes displaced fallback: %+v", a.state)
			}
		}
	}
}
