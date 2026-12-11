package main

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func TestYouTubeGatewayEligibility(t *testing.T) {
	if youtubeGatewayEligible([]youtubeCheck{{Stage: "dns"}, {Stage: "http", Code: 403}}, false, false) {
		t.Fatal("DNS or HTTP refusal alone triggered gateway")
	}
	if !youtubeGatewayEligible([]youtubeCheck{{Stage: "transfer", bytes: 16 << 10}}, false, false) ||
		!youtubeGatewayEligible(nil, true, false) || !youtubeGatewayEligible(nil, false, true) {
		t.Fatal("throttle or blocked address did not qualify for gateway")
	}
}

func TestSiteReserveGatewayNeverChangesDirectDial(t *testing.T) {
	calls := 0
	gateway := gatewayTestDialer(func(context.Context, string, string) (net.Conn, error) {
		calls++
		return nil, errors.New("gateway failed")
	})
	r := newMetaReserve(t.Context(), t.TempDir(), nil, func(context.Context, string, string) (net.Conn, error) {
		return nil, errMetaDirect
	}, &fakePAC{}, "127.0.0.1:17659", quietLog)
	r.allowYouTube([]string{"youtube.com"})
	r.mu.Lock()
	r.gateway = gateway
	r.open = func(context.Context) (metaDialer, error) { return nil, errors.New("WARP unavailable") }
	r.mu.Unlock()
	dial := func(addr string, wantCalls int) {
		t.Helper()
		_, err := r.Dial(t.Context(), "tcp", addr)
		if !errors.Is(err, errMetaDirect) || calls != wantCalls {
			t.Fatalf("dial %s: err=%v, gateway dials=%d, want %d", addr, err, calls, wantCalls)
		}
	}
	dial("www.youtube.com:443", 0)
	r.setYouTube(true, true)
	dial("example.org:443", 0)
	dial("www.youtube.com:443", 1)
	r.SetYouTube(false)
	dial("www.youtube.com:443", 1)
}

func TestSiteReserveFailedGatewayUsesExistingWARP(t *testing.T) {
	tn := &fakeMetaTunnel{}
	r, _ := newTestMeta(t, &fakePAC{}, tn)
	r.allowYouTube([]string{"googlevideo.com"})
	var gatewayDials, directDials int
	r.mu.Lock()
	r.tunnel = tn
	r.gateway = gatewayTestDialer(func(context.Context, string, string) (net.Conn, error) {
		gatewayDials++
		return nil, errors.New("gateway cannot reach this destination")
	})
	r.direct = func(context.Context, string, string) (net.Conn, error) {
		directDials++
		return nil, errMetaDirect
	}
	r.mu.Unlock()
	r.setYouTube(true, true)
	const addr = "rr1---test.googlevideo.com:443"
	conn, err := r.Dial(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatalf("existing WARP should reach %s: %v", addr, err)
	}
	_ = conn.Close()
	if gatewayDials != 1 || len(tn.dials) != 1 || tn.dials[0] != addr || directDials != 0 {
		t.Fatalf("gateway dials=%d, WARP dials=%v, direct dials=%d", gatewayDials, tn.dials, directDials)
	}
}

type selectiveMetaTunnel struct {
	*fakeMetaTunnel
	blocked string
	dials   int
}

func (tn *selectiveMetaTunnel) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if addr == tn.blocked {
		tn.dials++
		return nil, errors.New("destination unavailable over WARP")
	}
	return tn.fakeMetaTunnel.DialContext(ctx, network, addr)
}

func TestFailedGatewayFallbackDoesNotRestartSharedWARP(t *testing.T) {
	const addr = "rr1---test.googlevideo.com:443"
	tn := &selectiveMetaTunnel{fakeMetaTunnel: &fakeMetaTunnel{}, blocked: addr}
	r, now := newTestMeta(t, &fakePAC{}, &fakeMetaTunnel{})
	r.allowYouTube([]string{"googlevideo.com"})
	routeMetaGroup(r, *now, tn)
	r.mu.Lock()
	r.gateway = gatewayTestDialer(func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("destination unavailable over gateway")
	})
	r.mu.Unlock()
	r.setYouTube(true, true)
	for range metaBrokenDials {
		if _, err := r.Dial(t.Context(), "tcp", addr); !errors.Is(err, errMetaDirect) {
			t.Fatalf("expected direct after both reserves failed, got %v", err)
		}
	}
	if tn.dials != metaBrokenDials || !metaTunnelIs(r, tn) || tn.isClosed() {
		t.Fatal("destination-specific YouTube failures restarted the shared WARP tunnel")
	}
	conn, err := r.Dial(t.Context(), "tcp", "www.instagram.com:443")
	if err != nil {
		t.Fatalf("Instagram lost its working WARP route: %v", err)
	}
	_ = conn.Close()
}

func TestGatewayPublishesWhileMetaWARPIsUnavailable(t *testing.T) {
	pac := &fakePAC{}
	r, now := newTestMeta(t, pac, &fakeMetaTunnel{})
	r.allowYouTube([]string{"youtube.com"})
	r.mu.Lock()
	r.gateway = gatewayTestDialer(func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("unused")
	})
	r.until["instagram.com"] = now.Add(time.Hour)
	r.until["threads.com"] = now.Add(time.Hour)
	r.open = func(context.Context) (metaDialer, error) { return nil, errors.New("WARP unavailable") }
	r.mu.Unlock()

	r.setYouTube(true, true)
	waitMeta(t, r.YouTubePACActive)
	if !strings.Contains(r.PAC(), `"youtube.com"`) {
		t.Fatal("ready gateway was not included in the PAC")
	}
	assertMetaDirect := func() {
		t.Helper()
		script := r.PAC()
		if strings.Contains(script, `"instagram.com"`) || strings.Contains(script, `"threads.com"`) {
			t.Fatalf("unready Meta routes were included in the PAC: %s", script)
		}
	}
	assertMetaDirect()
	if _, err := r.Dial(t.Context(), "tcp", "www.instagram.com:443"); !errors.Is(err, errMetaDirect) {
		t.Fatalf("Meta must not use the gateway: %v", err)
	}

	waitMeta(t, func() bool { r.mu.Lock(); defer r.mu.Unlock(); return !r.opening })
	initial, _ := pac.Snapshot()
	tn := &fakeMetaTunnel{}
	r.mu.Lock()
	*now = r.retryAt
	r.open = func(context.Context) (metaDialer, error) { return tn, nil }
	r.mu.Unlock()
	r.check()
	waitMeta(t, func() bool {
		current, _ := pac.Snapshot()
		return current.AutoConfigURL != initial.AutoConfigURL
	})
	if script := r.PAC(); !strings.Contains(script, `"instagram.com"`) || !strings.Contains(script, `"threads.com"`) {
		t.Fatalf("ready Meta routes were not added to the PAC: %s", script)
	}
	tn.mu.Lock()
	tn.dead = true
	tn.mu.Unlock()
	r.mu.Lock()
	r.open = func(context.Context) (metaDialer, error) { return nil, errors.New("WARP unavailable again") }
	r.mu.Unlock()
	r.check()
	assertMetaDirect()
	if !r.YouTubePACActive() {
		t.Fatal("losing Meta WARP disabled the YouTube gateway")
	}
}

func TestYouTubeCanSwitchFromFailedWARPToProvenGateway(t *testing.T) {
	a, _ := recoveryFixture(t)
	a.fallback, a.routeName = true, "warp"
	a.consecutive = 2
	a.lastScan = time.Now()
	eligible, working := false, false
	var gatewayProbes, routeChanges int
	a.measure = func(context.Context, string, bool) []youtubeCheck {
		checks := goodYouTubeChecks(false)
		checks[0].Stage = "transfer"
		if eligible {
			checks[0].bytes = 16 << 10
		}
		return checks
	}
	a.tunnelMeasure = func(context.Context, string, bool) []youtubeCheck { return goodYouTubeChecks(false) }
	a.gatewayMeasure = func(context.Context, string, bool) []youtubeCheck {
		gatewayProbes++
		return goodYouTubeChecks(working)
	}
	a.route = func(enabled bool) {
		if !enabled || !a.onGateway {
			t.Fatal("switch must select the gateway without disabling the reserve")
		}
		routeChanges++
	}
	a.round(t.Context())
	if gatewayProbes != 0 {
		t.Fatal("ordinary direct failure must not probe the gateway")
	}
	eligible = true
	a.round(t.Context())
	if gatewayProbes != 1 || routeChanges != 0 || !a.fallback || a.onGateway {
		t.Fatal("an unproven gateway replaced WARP")
	}
	working = true
	a.round(t.Context())
	if gatewayProbes != 3 || routeChanges != 1 || !a.fallback || !a.onGateway {
		t.Fatal("eligible direct failure and confirmed WARP failure did not select the working gateway")
	}
}

func TestYouTubeGatewaySwitchRequiresPassingFailedWARPShape(t *testing.T) {
	a, _ := recoveryFixture(t)
	a.media, _ = a.p.mediaHost()
	a.fallback, a.routeName = true, "warp"
	a.consecutive = 2
	a.lastScan = time.Now()
	a.measure = func(context.Context, string, bool) []youtubeCheck {
		checks := goodYouTubeChecks(false)
		checks[0].Stage = "transfer"
		checks[0].bytes = 16 << 10
		return checks
	}
	measure := func(_ context.Context, _ string, short bool) []youtubeCheck {
		return goodYouTubeChecks(short)
	}
	a.tunnelMeasure = measure
	probes := 0
	a.gatewayMeasure = func(ctx context.Context, media string, short bool) []youtubeCheck {
		probes++
		return measure(ctx, media, short)
	}
	a.route = func(bool) { t.Fatal("gateway that fails the same handshake shape replaced WARP") }
	a.round(t.Context())
	a.round(t.Context())
	if probes != 1 || !a.fallback || a.onGateway {
		t.Fatalf("expected one gateway probe and WARP to stay selected; probes=%d, fallback=%v, gateway=%v", probes, a.fallback, a.onGateway)
	}
}

type gatewayTestDialer func(context.Context, string, string) (net.Conn, error)

func (d gatewayTestDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d(ctx, network, addr)
}
