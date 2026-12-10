package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"time"
)

const mobileAllowlistInterval = 30 * time.Second

type networkReachability uint8

const (
	reachUnknown networkReachability = iota
	reachOK
	reachFailed
)

var domesticChecks = []string{"https://ya.ru/", "https://vk.com/"}
var externalChecks = []string{"https://www.youtube.com/generate_204", "https://discord.com/api/v10/gateway", "https://www.cloudflare.com/cdn-cgi/trace"}

func detectMobileAllowlist(ctx context.Context, check func(context.Context, string) networkReachability) bool {
	domestic := make(chan networkReachability, len(domesticChecks))
	external := make(chan networkReachability, len(externalChecks))
	for _, target := range domesticChecks {
		go func() { domestic <- check(ctx, target) }()
	}
	for _, target := range externalChecks {
		go func() { external <- check(ctx, target) }()
	}
	online, blocked := false, true
	for range domesticChecks {
		online = (<-domestic == reachOK) || online
	}
	for range externalChecks {
		blocked = (<-external == reachFailed) && blocked
	}
	return ctx.Err() == nil && online && blocked
}

func checkAllowlistEndpoint(ctx context.Context, target string, watch probeWatcher) networkReachability {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return reachUnknown
	}
	probe := liveProbe{watch: watch}
	defer probe.finish()
	client := &http.Client{
		Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
			if err == nil {
				probe.connected(conn)
			}
			return conn, err
		}},
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return allowlistRequestFailure(ctx, err)
	}
	resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusForbidden, http.StatusUnavailableForLegalReasons:
		return reachFailed
	default:
		if resp.StatusCode >= 200 && resp.StatusCode < 400 {
			return reachOK
		}
		return reachUnknown
	}
}

func allowlistRequestFailure(ctx context.Context, err error) networkReachability {
	_, dns := errors.AsType[*net.DNSError](err)
	_, cert := errors.AsType[*tls.CertificateVerificationError](err)
	if dns || cert || ctx.Err() != nil {
		return reachUnknown
	}
	return reachFailed
}

type mobileAllowlist struct {
	network atomic.Pointer[string]
}

func (a *mobileAllowlist) active() bool {
	network := a.network.Load()
	return network != nil && *network == networkFingerprint()
}

func (a *mobileAllowlist) run(ctx context.Context, logger *slog.Logger, watch probeWatcher, wake chan<- struct{}) {
	path := filepath.Join(defaultStateDir, "mobile-allowlist.json")
	for {
		network := networkFingerprint()
		active := detectMobileAllowlist(ctx, func(ctx context.Context, target string) networkReachability {
			return checkAllowlistEndpoint(ctx, target, watch)
		})
		if ctx.Err() != nil {
			return
		}
		if network != networkFingerprint() {
			active = false
		}
		var detected *string
		if active {
			detected = &network
		}
		changed := (a.network.Swap(detected) != nil) != active
		if changed {
			logger.Info("мобильный режим белых списков", "обнаружен", active)
		}
		writeYouTubeJSON(path, struct {
			PID    int       `json:"pid"`
			At     time.Time `json:"at"`
			Active bool      `json:"active"`
		}{enginePID(), time.Now().UTC(), active})
		if changed {
			select {
			case wake <- struct{}{}:
			default:
			}
		}
		if !sleepContext(ctx, mobileAllowlistInterval) {
			return
		}
	}
}
