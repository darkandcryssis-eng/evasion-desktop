package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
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
	var health discordTunnelHealth
	for round := 1; round <= 3; round++ {
		useDirect, vpnErr, directReason := health.check(t.Context(), viaVPN, direct, gateway, download)
		if useDirect != (round == 3) || vpnErr == nil || directReason != "" {
			t.Fatalf("round %d = (%v, %v, %q); want direct only after two successful direct checks", round, useDirect, vpnErr, directReason)
		}
		if vpnDownloads != round || directDownloads != round-1 {
			t.Fatalf("round %d downloads: VPN %d, direct %d", round, vpnDownloads, directDownloads)
		}
	}
	vpnDownloadOK = true
	if useDirect, vpnErr, _ := health.check(t.Context(), viaVPN, direct, gateway, download); useDirect || vpnErr != nil || directDownloads != 2 {
		t.Fatalf("healthy VPN: useDirect=%v VPN error=%v direct downloads=%d", useDirect, vpnErr, directDownloads)
	}
}

func TestDiscordDirectProxyResetsRouteHealth(t *testing.T) {
	defer discordDirectProven.Store(false)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	route := netbind.Route{Tunnel: true}
	server := newDiscordDirectServer(route, logger)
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
