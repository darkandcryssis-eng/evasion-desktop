package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fitting-1c/evasion/internal/youtubeproxy"
)

func TestSpotifyWARP(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	route := newWARPRoute("", nil, logger)
	tunnel := &fakeWARP{}
	route.tunnel = tunnel
	pac := &fakePAC{}
	if spotifyProxyListen == defaultTelegramTunnelListen {
		t.Fatal("Spotify and Telegram must not share a listener address")
	}
	s := newSitePAC(context.Background(), route, pac, spotifyProxyListen, logger, false, true)
	t.Cleanup(s.Close)
	if !s.enableSpotify() || !strings.Contains(pac.url(), "/proxy.pac") ||
		!strings.Contains(s.PAC(), `dnsDomainIs(host, ".scdn.co")`) ||
		strings.Contains(s.PAC(), "PROXY "+spotifyProxyListen+"; DIRECT") {
		t.Fatalf("Spotify PAC not installed as a strict route: %s", s.PAC())
	}
	direct := false
	dial := spotifyDialer(context.Background(), route, func(context.Context, string, string) (net.Conn, error) {
		direct = true
		return nil, nil
	})
	conn, err := dial(context.Background(), "tcp", "api.spotify.com:443")
	if err != nil || conn == nil || direct {
		t.Fatalf("Spotify didn't use the tunnel: conn=%v, err=%v, direct=%t", conn, err, direct)
	}
	_ = conn.Close()
	tunnel.fail.Store(true)
	if _, err = dial(context.Background(), "tcp", "api.spotify.com:443"); err == nil || direct {
		t.Fatal("failed WARP connection must not fall back to a direct Spotify connection")
	}
	_, _ = dial(context.Background(), "tcp", "unrelated.akamaized.net:443")
	if !direct || spotifyHost("notspotify.com") || spotifyHost("spotify.com.invalid") || spotifyHost("rpc.spotilocal.com") {
		t.Fatal("non-Spotify or local hosts must not use the Spotify tunnel")
	}
}

func TestSpotifyAndDiscordListenersShareWARP(t *testing.T) {
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	tunnel := &fakeWARP{}
	var opened atomic.Int32
	reserve := newTestWARPRoute(func(context.Context, string, string) (net.Conn, error) {
		return nil, fmt.Errorf("unexpected direct dial")
	}, tunnel, &opened)
	defer reserve.Close()
	spotify, _, err := startSpotifyProxy(ctx, "127.0.0.1:0", reserve, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer spotify.Close()
	reserve.Force(ctx, "discord.com")
	discord, err := startDiscordWatchProxy(ctx, "127.0.0.1:0", false, false, reserve, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer discord.Close()
	waitTunnel(t, reserve)
	connect := func(listen, host string) {
		t.Helper()
		conn, err := net.DialTimeout("tcp", listen, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		if _, err := fmt.Fprintf(conn, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", host, host); err != nil {
			t.Fatal(err)
		}
		response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("%s: %s", host, response.Status)
		}
	}
	connect(spotify.Listen, "api.spotify.com")
	connect(discord.Listen, "discord.com")
	spotify.Close()
	connect(discord.Listen, "discord.com")
	if opened.Load() != 1 || tunnel.dials.Load() != 3 {
		t.Fatalf("WARP sessions opened: %d; shared tunnel dials: %d", opened.Load(), tunnel.dials.Load())
	}
}

func TestSpotifySharesYouTubePAC(t *testing.T) {
	pac := &fakePACSettings{}
	url := "http://" + defaultYouTubeTunnelListen + "/proxy.pac"
	restore, err := installYouTubePAC(pac, t.TempDir()+"/backup.json", url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restore)
	script := youtubeproxy.PACWithRoute(defaultYouTubeTunnelListen, spotifyProxyListen, spotifyDomains[:])
	for _, want := range []string{`host == "youtube.com"`, `host == "spotify.com"`,
		`return "PROXY ` + defaultYouTubeTunnelListen + `; DIRECT"`,
		`return "PROXY ` + spotifyProxyListen + `"`, `return "DIRECT"`} {
		if !strings.Contains(script, want) {
			t.Errorf("shared PAC missing %q: %s", want, script)
		}
	}
	if pac.current.AutoConfigURL != url || pac.notified != 1 {
		t.Fatalf("YouTube did not retain the single Windows PAC: %+v", pac.current)
	}
	if strings.Index(script, `host == "youtube.com"`) >= strings.Index(script, `host == "spotify.com"`) {
		t.Fatal("YouTube must have priority in the shared PAC")
	}
	restore()
	if pac.current.AutoConfigURL != "" || pac.notified != 2 {
		t.Fatalf("shared PAC did not restore Windows settings: %+v", pac.current)
	}
}
