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

func TestDiscordTunnelHealthChecksVPNDownloadBeforeKeepingRoute(t *testing.T) {
	vpnRoute := errors.New("VPN route")
	viaVPN := func(context.Context, string, string) (net.Conn, error) { return nil, vpnRoute }
	direct := func(context.Context, string, string) (net.Conn, error) { return nil, nil }
	gateway := func(context.Context, netbind.DialContextFunc) error { return nil }
	vpnDownloads, directDownloads := 0, 0
	vpnDownloadOK := false
	download := func(ctx context.Context, dial netbind.DialContextFunc) (string, bool) {
		if _, err := dial(ctx, "tcp", ""); err == vpnRoute {
			vpnDownloads++
			return "app asset stalled", vpnDownloadOK
		}
		directDownloads++
		return "ok", true
	}
	update := func(context.Context, netbind.DialContextFunc) (string, string, bool) { return "ok", "", true }
	var health discordTunnelHealth
	for round := 1; round <= 3; round++ {
		useDirect, vpnErr, directReason := health.check(t.Context(), viaVPN, direct, gateway, download, update)
		if useDirect != (round == 3) || vpnErr == nil || directReason != "" {
			t.Fatalf("round %d = (%v, %v, %q); want direct only after two successful direct checks", round, useDirect, vpnErr, directReason)
		}
		if vpnDownloads != round || directDownloads != round-1 {
			t.Fatalf("round %d downloads: VPN %d, direct %d", round, vpnDownloads, directDownloads)
		}
	}
	vpnDownloadOK = true
	if useDirect, vpnErr, _ := health.check(t.Context(), viaVPN, direct, gateway, download, update); useDirect || vpnErr != nil || directDownloads != 2 {
		t.Fatalf("healthy VPN: useDirect=%v VPN error=%v direct downloads=%d", useDirect, vpnErr, directDownloads)
	}
}

func TestDiscordTunnelHealthRejectsRouteWithStalledUpdater(t *testing.T) {
	vpnRoute := errors.New("VPN route")
	viaVPN := func(context.Context, string, string) (net.Conn, error) { return nil, vpnRoute }
	direct := func(context.Context, string, string) (net.Conn, error) { return nil, nil }
	gateway := func(context.Context, netbind.DialContextFunc) error { return nil }
	download := func(context.Context, netbind.DialContextFunc) (string, bool) { return "ok", true }
	directUpdateOK := false
	update := func(ctx context.Context, dial netbind.DialContextFunc) (string, string, bool) {
		if _, err := dial(ctx, "tcp", ""); err == vpnRoute || !directUpdateOK {
			return "manifest timed out", "updates.discord.com", false
		}
		return "ok", "", true
	}
	var health discordTunnelHealth
	for round := 1; round <= 4; round++ {
		directUpdateOK = round >= 3
		useDirect, vpnErr, directReason := health.check(t.Context(), viaVPN, direct, gateway, download, update)
		if useDirect != (round == 4) || vpnErr == nil || !strings.Contains(vpnErr.Error(), "updates.discord.com") {
			t.Fatalf("round %d: useDirect=%v, VPN error=%v", round, useDirect, vpnErr)
		}
		if (directReason != "") != (round == 2) {
			t.Fatalf("round %d: unexpected direct failure %q", round, directReason)
		}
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
	conn, err := server.Passthrough(t.Context(), "tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
}

func TestDiscordVPNDialRetriesAAAAOnlyHostname(t *testing.T) {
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
	if _, err := discordVPNDial(bound, unbound)(t.Context(), "tcp", target); err != nil || !triedIPv6 {
		t.Fatalf("IPv6 fallback tried=%v, error=%v", triedIPv6, err)
	}
}

func TestDiscordDirectProxyResetsRouteHealth(t *testing.T) {
	defer discordDirectProven.Store(false)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	route := netbind.Route{Tunnel: true}
	server := newDiscordDirectServer(newDiscordTunnelDials(route, netbind.Dialer), logger)
	if server.NoReply != 0 {
		t.Fatalf("TUN NoReply = %v; want 0", server.NoReply)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	discordDirectProven.Store(true)
	p, err := startDiscordDirectProxy(ctx, route, "127.0.0.1:0", logger)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if !server.Reroute("gateway.discord.gg") {
		t.Fatal("TUN startup reused direct health from the old route")
	}
	p.Close()

	busy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	discordDirectProven.Store(true)
	if p, err := startDiscordDirectProxy(ctx, route, busy.Addr().String(), logger); err == nil {
		p.Close()
		t.Fatal("TUN proxy unexpectedly listened on an occupied port")
	}
	if !discordDirectProven.Load() {
		t.Fatal("failed listener changed route health")
	}
}

func TestDiscordDirectProxyClearsHealthOnClose(t *testing.T) {
	defer discordDirectProven.Store(false)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	p, err := startDiscordDirectProxy(t.Context(), netbind.Route{}, "127.0.0.1:0", logger)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	discordDirectProven.Store(true)
	p.Close()
	if discordDirectProven.Load() {
		t.Fatal("closed TUN proxy left the old direct path marked healthy")
	}
}
