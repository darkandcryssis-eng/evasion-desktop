package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"testing"

	"github.com/fitting-1c/evasion/internal/netbind"
)

func TestDiscordDirectProxyResetsRouteHealth(t *testing.T) {
	defer discordDirectProven.Store(false)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	route := netbind.Route{Tunnel: true}
	server := newDiscordDirectServer(route, logger)
	if server.NoReply != discordNoReply {
		t.Fatalf("TUN NoReply = %v; want %v", server.NoReply, discordNoReply)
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
