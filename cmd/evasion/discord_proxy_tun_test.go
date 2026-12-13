package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"

	"github.com/fitting-1c/evasion/internal/netbind"
)

func TestDiscordTunnelHealthChecksDirectDownloadBeforeKeepingRoute(t *testing.T) {
	vpnRoute := errors.New("VPN route")
	viaVPN := func(context.Context, string, string) (net.Conn, error) { return nil, vpnRoute }
	direct := func(context.Context, string, string) (net.Conn, error) { return nil, nil }
	gateway := func(context.Context, netbind.DialContextFunc) error { return nil }
	vpnDownloads, directDownloads := 0, 0
	directDownloadOK := false
	download := func(ctx context.Context, dial netbind.DialContextFunc) (string, bool) {
		if _, err := dial(ctx, "tcp", ""); err == vpnRoute {
			vpnDownloads++
			return "ok", true
		}
		directDownloads++
		return "app asset stalled", directDownloadOK
	}
	update := func(context.Context, netbind.DialContextFunc) (string, string, bool) { return "ok", "", true }
	var health discordTunnelHealth
	for round := 1; round <= 3; round++ {
		useVPN, directErr, vpnErr := health.check(t.Context(), direct, viaVPN, gateway, download, update)
		if useVPN != (round == 3) || directErr == nil || vpnErr != nil {
			t.Fatalf("round %d = (%v, %v, %v); want VPN only after two failed direct checks and two successful VPN checks", round, useVPN, directErr, vpnErr)
		}
		if directDownloads != round || vpnDownloads != round-1 {
			t.Fatalf("round %d downloads: VPN %d, direct %d", round, vpnDownloads, directDownloads)
		}
	}
	directDownloadOK = true
	if useVPN, directErr, _ := health.check(t.Context(), direct, viaVPN, gateway, download, update); !useVPN || directErr != nil || vpnDownloads != 2 {
		t.Fatalf("first passing direct probe: useVPN=%v direct error=%v VPN downloads=%d", useVPN, directErr, vpnDownloads)
	}
	if useVPN, directErr, _ := health.check(t.Context(), direct, viaVPN, gateway, download, update); useVPN || directErr != nil || vpnDownloads != 2 {
		t.Fatalf("healthy direct route: useVPN=%v direct error=%v VPN downloads=%d", useVPN, directErr, vpnDownloads)
	}
}

func TestDiscordTunnelHealthRejectsRouteWithStalledUpdater(t *testing.T) {
	vpnRoute := errors.New("VPN route")
	viaVPN := func(context.Context, string, string) (net.Conn, error) { return nil, vpnRoute }
	direct := func(context.Context, string, string) (net.Conn, error) { return nil, nil }
	gateway := func(context.Context, netbind.DialContextFunc) error { return nil }
	download := func(context.Context, netbind.DialContextFunc) (string, bool) { return "ok", true }
	vpnUpdateOK := false
	update := func(ctx context.Context, dial netbind.DialContextFunc) (string, string, bool) {
		if _, err := dial(ctx, "tcp", ""); err != vpnRoute || !vpnUpdateOK {
			return "manifest timed out", "updates.discord.com", false
		}
		return "ok", "", true
	}
	var health discordTunnelHealth
	for round := 1; round <= 4; round++ {
		vpnUpdateOK = round >= 3
		useVPN, directErr, vpnErr := health.check(t.Context(), direct, viaVPN, gateway, download, update)
		if useVPN != (round == 4) || directErr == nil || !strings.Contains(directErr.Error(), "updates.discord.com") {
			t.Fatalf("round %d: useVPN=%v, direct error=%v", round, useVPN, directErr)
		}
		if (vpnErr != nil) != (round == 2) {
			t.Fatalf("round %d: unexpected VPN failure %v", round, vpnErr)
		}
	}
}

func TestDiscordTunnelHealthStaysOnVPNWhileDirectProbesAlternate(t *testing.T) {
	directErr := errors.New("direct gateway stalled")
	directOK := false
	direct := func(context.Context, string, string) (net.Conn, error) {
		if !directOK {
			return nil, directErr
		}
		return nil, nil
	}
	viaVPN := func(context.Context, string, string) (net.Conn, error) { return nil, nil }
	gateway := func(ctx context.Context, dial netbind.DialContextFunc) error {
		_, err := dial(ctx, "tcp", "gateway.discord.gg:443")
		return err
	}
	download := func(context.Context, netbind.DialContextFunc) (string, bool) { return "ok", true }
	update := func(context.Context, netbind.DialContextFunc) (string, string, bool) { return "ok", "", true }
	var health discordTunnelHealth
	for round, step := range []struct{ directOK, wantVPN bool }{
		{false, false}, {false, false}, {false, true},
		{true, true}, {false, true}, {true, true}, {false, true},
		{true, true}, {true, false},
	} {
		directOK = step.directOK
		useVPN, _, vpnErr := health.check(t.Context(), direct, viaVPN, gateway, download, update)
		if useVPN != step.wantVPN || vpnErr != nil {
			t.Fatalf("round %d: directOK=%v useVPN=%v VPN error=%v; want useVPN=%v", round+1, directOK, useVPN, vpnErr, step.wantVPN)
		}
	}
}

func TestDiscordTunnelHealthWakesDirectSelectionWhileOnVPN(t *testing.T) {
	errDirect := errors.New("direct")
	direct := func(context.Context, string, string) (net.Conn, error) { return nil, errDirect }
	vpn := func(context.Context, string, string) (net.Conn, error) { return nil, nil }
	var directFailed bool
	gateway := func(ctx context.Context, dial netbind.DialContextFunc) error {
		_, err := dial(ctx, "tcp4", "")
		if directFailed && err == errDirect {
			return errors.New("gateway stalled")
		}
		return nil
	}
	download := func(context.Context, netbind.DialContextFunc) (string, bool) { return "ok", true }
	update := func(context.Context, netbind.DialContextFunc) (string, string, bool) { return "ok", "", true }
	var requests []string
	health := discordTunnelHealth{onDirectFailure: func(host string) { requests = append(requests, host) }}
	for round := range 5 {
		directFailed = round > 0
		useVPN, _, _ := health.check(t.Context(), direct, vpn, gateway, download, update)
		wantRequests := 0
		if round >= 3 {
			wantRequests = 1
		}
		if useVPN != (round >= 3) || len(requests) != wantRequests {
			t.Fatalf("round %d: useVPN=%v, direct selection requests=%v", round, useVPN, requests)
		}
	}
	if requests[0] != discordGatewayHost {
		t.Fatalf("selection requested for %q, want %q", requests[0], discordGatewayHost)
	}
}

func TestDiscordTUNServerUsesDetectedAdapterIndexes(t *testing.T) {
	const vpnIndex, physicalIndex = 42, 13
	vpnErr, directErr := errors.New("VPN adapter"), errors.New("physical adapter")
	dials := newDiscordTunnelDials(netbind.Route{
		Tunnel: true, Default: netbind.Adapter{Index: vpnIndex}, Physical: netbind.Adapter{Index: physicalIndex},
	}, func(index uint32) netbind.DialContextFunc {
		return func(context.Context, string, string) (net.Conn, error) {
			switch index {
			case vpnIndex:
				return nil, vpnErr
			case physicalIndex:
				return nil, directErr
			default:
				t.Fatalf("unexpected adapter index %d", index)
				return nil, nil
			}
		}
	})
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server := newDiscordDirectServer(dials, logger)
	if _, err := server.Passthrough(t.Context(), "tcp", "updates.discord.com:443"); err != vpnErr {
		t.Fatalf("VPN dial selected %v, want %v", err, vpnErr)
	}
	if _, err := server.Dial(t.Context(), "tcp", "updates.discord.com:443"); err != directErr {
		t.Fatalf("direct dial selected %v, want %v", err, directErr)
	}
	defer discordVPNFallback.Store(false)
	discordVPNFallback.Store(true)
	if !server.Reroute("gateway.discord.gg") {
		t.Fatal("proven VPN fallback does not route new gateway connections")
	}
}

func TestDiscordTUNServerDialsIPv6OnlyDestination(t *testing.T) {
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer listener.Close()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server := newDiscordDirectServer(newDiscordTunnelDials(netbind.Route{
		Tunnel: true, Default: netbind.Adapter{Index: 42},
	}, netbind.Dialer), logger)
	for _, dial := range []netbind.DialContextFunc{
		netbind.DialContextFunc(server.Dial), netbind.DialContextFunc(server.Passthrough),
	} {
		conn, err := dial(t.Context(), "tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
	}
}

func TestDiscordBoundDialRetriesAAAAOnlyHostname(t *testing.T) {
	const target = "ipv6-only.example:443"
	bound := func(context.Context, string, string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: "tcp4", Err: &net.DNSError{IsNotFound: true}}
	}
	var triedIPv6 bool
	unbound := func(_ context.Context, network, address string) (net.Conn, error) {
		if network != "tcp6" || address != target {
			t.Fatalf("fallback dial = %s %s; want tcp6 %s", network, address, target)
		}
		triedIPv6 = true
		return nil, nil
	}
	if _, err := discordBoundDial(bound, unbound)(t.Context(), "tcp", target); err != nil || !triedIPv6 {
		t.Fatalf("IPv6 fallback tried=%v, error=%v", triedIPv6, err)
	}
}

func TestDiscordDirectProxyResetsRouteHealth(t *testing.T) {
	defer discordVPNFallback.Store(false)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	route := netbind.Route{Tunnel: true}
	server := newDiscordDirectServer(newDiscordTunnelDials(route, netbind.Dialer), logger)
	if server.NoReply != 0 {
		t.Fatalf("TUN NoReply = %v; want 0", server.NoReply)
	}
	if server.DirectNoReply != discordNoReply {
		t.Fatalf("TUN silent-direct retry = %v; want %v", server.DirectNoReply, discordNoReply)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	discordVPNFallback.Store(true)
	p, err := startDiscordDirectProxy(ctx, route, "127.0.0.1:0", logger, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, host := range []string{"gateway.discord.gg", "discord.com", "updates.discord.com", "cdn.discordapp.com"} {
		if server.Reroute(host) {
			t.Fatalf("TUN startup routed %s through VPN instead of starting on physical bypass", host)
		}
	}
	if !server.Reroute("c-hel01.example.discord.media") {
		t.Fatal("TUN startup changed voice signaling route")
	}
	p.Close()

	busy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	discordVPNFallback.Store(true)
	if p, err := startDiscordDirectProxy(ctx, route, busy.Addr().String(), logger, nil); err == nil {
		p.Close()
		t.Fatal("TUN proxy unexpectedly listened on an occupied port")
	}
	if !discordVPNFallback.Load() {
		t.Fatal("failed listener changed route health")
	}
}

func TestDiscordDirectProxyClearsHealthOnClose(t *testing.T) {
	defer discordVPNFallback.Store(false)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	p, err := startDiscordDirectProxy(t.Context(), netbind.Route{}, "127.0.0.1:0", logger, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	discordVPNFallback.Store(true)
	p.Close()
	if discordVPNFallback.Load() {
		t.Fatal("closed TUN proxy left the old VPN fallback enabled")
	}
}
