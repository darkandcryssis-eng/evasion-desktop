package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"strings"

	"github.com/fitting-1c/evasion/internal/discordproxy"
)

const spotifyProxyListen = "127.0.0.1:17660"

var spotifyDomains = [...]string{
	"spotify.com", "spotifycdn.com", "spotifycdn.net", "spotifyedge.com",
	"scdn.co", "pscdn.co",
	"audio-ak-spotify-com.akamaized.net", "audio-akp-spotify-com.akamaized.net",
	"audio-ak-spotify-com.akamaized-staging.net", "audio4-ak-spotify-com.akamaized.net",
}

func spotifyHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, domain := range spotifyDomains {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return true
		}
	}
	return false
}

func (s *siteReserve) enableSpotify() bool {
	if !s.publish() {
		return false
	}
	s.route.ensure(s.ctx)
	return true
}

func spotifyDialer(parent context.Context, route *warpRoute, fallback discordproxy.DialContextFunc) discordproxy.DialContextFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if host, _, err := net.SplitHostPort(address); err == nil && spotifyHost(host) {
			route.mu.Lock()
			tn := route.tunnel
			route.mu.Unlock()
			if tn == nil {
				route.ensure(parent)
				return nil, errors.New("туннель WARP ещё не готов")
			}
			return route.viaTunnel(ctx, tn, network, address)
		}
		if fallback != nil {
			return fallback(ctx, network, address)
		}
		return nil, errors.New("адрес не относится к Spotify")
	}
}

func startSpotifyProxy(parent context.Context, logger *slog.Logger) (*discordDirectProxy, error) {
	ln, err := net.Listen("tcp4", spotifyProxyListen)
	if err != nil {
		return nil, err
	}
	ctx, stop := context.WithCancel(parent)
	reserve := newWARPRoute(defaultStateDir, nil, logger)
	sites := newSitePAC(ctx, reserve, windowsPACSettings{}, ln.Addr().String(), logger, false, true)
	if !sites.enableSpotify() {
		stop()
		_ = ln.Close()
		sites.Close()
		return nil, errors.New("не удалось подключить сценарий прокси Windows")
	}
	p := &discordDirectProxy{Listen: ln.Addr().String(), cancel: stop, done: make(chan struct{})}
	dial := spotifyDialer(ctx, reserve, nil)
	server := &discordproxy.Server{Dial: dial, Passthrough: dial, PAC: sites.PAC, Logger: logger}
	go func() {
		_ = server.Serve(ctx, ln)
		sites.Close()
		reserve.Close()
		close(p.done)
	}()
	return p, nil
}
