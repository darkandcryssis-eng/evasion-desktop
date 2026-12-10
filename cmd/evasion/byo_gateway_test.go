package main

import (
	"context"
	"errors"
	"net"
	"testing"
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

type gatewayTestDialer func(context.Context, string, string) (net.Conn, error)

func (d gatewayTestDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d(ctx, network, addr)
}
