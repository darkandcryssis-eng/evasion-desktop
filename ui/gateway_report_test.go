package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fitting-1c/evasion-ui/internal/netcheck"
)

func writeState(t *testing.T, dir, name, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "state"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state", name), []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestGatewayHealthFallsBackToDirectWithoutDiscordClient(t *testing.T) {
	direct := false
	r := clientRouteCheck(context.Background(), netcheck.DiscordGateway, func(context.Context, string) (netcheck.ProxyRoute, error) {
		return netcheck.ProxyRoute{}, netcheck.ErrDiscordNotRunning
	}, func(_ context.Context, ep netcheck.Endpoint) netcheck.Result {
		direct = true
		return netcheck.Result{ID: ep.ID, Status: "ok"}
	})
	if !direct || r.Status != "ok" {
		t.Fatalf("direct=%v result=%+v", direct, r)
	}
}

func TestGatewayHealthUsesDiscordClientProxy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	r := clientRouteCheck(context.Background(), netcheck.DiscordGateway, func(context.Context, string) (netcheck.ProxyRoute, error) {
		return netcheck.ProxyRoute{Kind: netcheck.RouteEvasionProxy, Address: addr}, nil
	}, func(context.Context, netcheck.Endpoint) netcheck.Result {
		t.Fatal("client route must not fall back to the direct path")
		return netcheck.Result{}
	})
	if r.ID != netcheck.DiscordGateway.ID || r.Route != netcheck.RouteEvasionProxy || healthCheckFailed(r) == "" {
		t.Fatalf("proxy failure must be reported: %+v", r)
	}
}

func TestDiscordProxyFileInReport(t *testing.T) {
	dir := t.TempDir()
	if discordProxyLines(dir) != nil || discordProxyFileStats(dir) != nil {
		t.Fatal("missing file must add nothing")
	}
	writeState(t, dir, "discord-proxy.json", `{"at":"2026-12-07T19:32:00Z","hosts":[
		{"host":"cdn.discordapp.com","connections":40,"active":2,"replied":38,"unreplied":2,"silent":1,"down":4096},
		{"host":"discord.com","connections":9,"active":1,"replied":9,"down":2048},
		{"host":"gateway.discord.gg","connections":5,"active":0,"replied":1,"unreplied":4,"silent":4,"down":1024}]}`)
	lines := discordProxyLines(dir)
	if len(lines) != 4 || !strings.HasPrefix(lines[1], "gateway.discord.gg: соединений 5, открыто 0, ответил 1, без ответа 4 (на отправленные данные 4)") ||
		!strings.HasPrefix(lines[2], "discord.com:") || !strings.HasPrefix(lines[3], "cdn.discordapp.com:") {
		t.Fatalf("lines: %q", lines)
	}
	stats := discordProxyFileStats(dir)
	if stats == nil || stats.At != "2026-12-07T19:32:00Z" || !slices.Equal(stats.Hosts, []reportDiscordProxyHost{
		{"discord.com", 9, 9, 0}, {"gateway.discord.gg", 5, 1, 4},
	}) {
		t.Fatalf("stats: %+v", stats)
	}
}

func TestWARPHostsInReport(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 7, 19, 33, 0, 0, time.UTC)
	if warpHostsLines(dir, now) != nil {
		t.Fatal("missing file must add nothing")
	}
	writeState(t, dir, "warp-hosts.json", `{"gateway.discord.gg":"2026-12-07T20:00:00Z","cdn.discordapp.com":"2026-12-07T20:00:00Z",
		"updates.discord.com":"2026-12-07T19:00:00Z","youtubei.googleapis.com":"2026-12-07T20:00:00Z","private.example":"2026-12-07T20:00:00Z"}`)
	want := []string{"--- резерв WARP ---", "через туннель: Discord 2, других сервисов 1, прочих узлов 1",
		"Discord: cdn.discordapp.com gateway.discord.gg", "сервисы: youtubei.googleapis.com"}
	if got := warpHostsLines(dir, now); !slices.Equal(got, want) {
		t.Fatalf("got %q", got)
	}
}

func TestReportKeepsDiscordGatewayClientProbe(t *testing.T) {
	a := NewApp()
	a.discordGatewayClientResult = ServiceDiagnostic{ID: discordGatewayClientDiagnostic, Route: netcheck.RouteEvasionProxy, Status: "fail", Steps: []ServiceStep{
		{ID: "route", Status: "ok", Code: "route_ok"},
		{ID: "gateway", Status: "fail", Code: "gateway_timeout", Detail: "private-detail"},
	}}
	report := a.collectSafeReport()
	i := slices.IndexFunc(report.Services, func(s reportService) bool { return s.Service == discordGatewayClientDiagnostic })
	if i < 0 || report.Services[i].Route != netcheck.RouteEvasionProxy || len(report.Services[i].Steps) != 2 {
		t.Fatalf("services: %+v", report.Services)
	}
}
