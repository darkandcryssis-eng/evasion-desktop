package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fitting-1c/evasion/internal/netbind"
)

func TestDiscordTunnelHealthStartsVPNCheckDuringDirectStartup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vpnRoute := errors.New("VPN route")
		viaVPN := func(context.Context, string, string) (net.Conn, error) { return nil, vpnRoute }
		direct := func(context.Context, string, string) (net.Conn, error) { return nil, nil }
		gateway := func(ctx context.Context, dial netbind.DialContextFunc) error {
			if _, err := dial(ctx, "tcp4", ""); err == vpnRoute {
				time.Sleep(2 * time.Second)
				return nil
			}
			time.Sleep(3 * time.Second)
			return errors.New("direct gateway stalled")
		}
		download := func(context.Context, netbind.DialContextFunc) (string, bool) { return "ok", true }
		update := func(context.Context, netbind.DialContextFunc) (string, string, bool) { return "ok", "", true }
		var health discordTunnelHealth
		start := time.Now()
		useVPN, directErr, vpnErr := health.check(t.Context(), direct, viaVPN, gateway, download, update)
		if elapsed := time.Since(start); !useVPN || directErr == nil || vpnErr != nil || elapsed != 3*time.Second {
			t.Fatalf("startup after %v: useVPN=%v directErr=%v vpnErr=%v; want VPN as soon as direct fails at 3s", elapsed, useVPN, directErr, vpnErr)
		}
	})
}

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
	health := discordTunnelHealth{checked: true}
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
		if (vpnErr != nil) != (round <= 2) {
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
		{false, true}, {false, true}, {false, true},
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
	health := discordTunnelHealth{checked: true, onDirectFailure: func(host string) { requests = append(requests, host) }}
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

func TestDiscordTunnelHealthWakesSelectionWhenBothRoutesFailAfterStartup(t *testing.T) {
	ctx := t.Context()
	var requests []string
	health := discordTunnelHealth{checked: true, onDirectFailure: func(host string) { requests = append(requests, host) }}
	failed := false
	gateway := func(context.Context, netbind.DialContextFunc) error {
		if failed {
			return errors.New("gateway stalled on both routes")
		}
		return nil
	}
	download := func(context.Context, netbind.DialContextFunc) (string, bool) { return "ok", true }
	update := func(context.Context, netbind.DialContextFunc) (string, string, bool) { return "ok", "", true }
	for i := range 4 {
		failed = i > 0
		useVPN, _, vpnErr := health.check(ctx, nil, nil, gateway, download, update)
		if useVPN || (vpnErr != nil) != (i >= 2) {
			t.Fatalf("poll %d: useVPN=%v vpnErr=%v", i, useVPN, vpnErr)
		}
		if i < 2 && len(requests) != 0 {
			t.Fatalf("poll %d woke selection before both routes failed: %v", i, requests)
		}
	}
	if len(requests) != 1 || requests[0] != discordGatewayHost {
		t.Fatalf("selection requests = %v, want [%s]", requests, discordGatewayHost)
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

func TestDiscordTUNPickerUsesSavedAddressOnPhysicalAdapterOnly(t *testing.T) {
	const physical, vpn = 13, 42
	const saved, target = "8.6.112.0", discordGatewayHost + ":443"
	type dialCall struct {
		index            uint32
		network, address string
	}
	var calls []dialCall
	dials := newDiscordTunnelDials(netbind.Route{
		Tunnel: true, Default: netbind.Adapter{Index: vpn}, Physical: netbind.Adapter{Index: physical},
	}, func(index uint32) netbind.DialContextFunc {
		return func(_ context.Context, network, address string) (net.Conn, error) {
			calls = append(calls, dialCall{index, network, address})
			conn, peer := net.Pipe()
			peer.Close()
			return conn, nil
		}
	})
	path := t.TempDir() + "/addr.json"
	data, err := json.Marshal(discordAddrSaved{Addrs: []string{saved}, At: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.DiscardHandler)
	dials, picker := newDiscordTunnelPicker(dials, path, logger)
	if len(picker.good) != 1 || picker.good[0] != saved || picker.pin != nil || picker.path != "" {
		t.Fatalf("TUN picker should load the saved address without rewriting shared state: %v", picker.good)
	}
	picker.probe(t.Context(), saved)
	picker.serves(t.Context(), saved, discordGatewayHost)
	picker.served[saved+"|"+discordGatewayHost] = true
	picker.settle()

	server := newDiscordDirectServer(dials, logger)
	for _, dial := range []netbind.DialContextFunc{netbind.DialContextFunc(server.Dial), selfProbeDial(dials.direct), dials.vpn} {
		conn, err := dial(t.Context(), "tcp", target)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}
	want := []dialCall{
		{physical, "tcp4", saved + ":443"}, {physical, "tcp4", saved + ":443"},
		{physical, "tcp4", saved + ":443"}, {physical, "tcp4", saved + ":443"}, {vpn, "tcp", target},
	}
	if !slices.Equal(calls, want) {
		t.Fatalf("dial calls = %v, want %v", calls, want)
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
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	discordVPNFallback.Store(true)
	p, err := startDiscordDirectProxy(ctx, route, "127.0.0.1:0", logger, nil, nil)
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
	if p, err := startDiscordDirectProxy(ctx, route, busy.Addr().String(), logger, nil, nil); err == nil {
		p.Close()
		t.Fatal("TUN proxy unexpectedly listened on an occupied port")
	}
	if !discordVPNFallback.Load() {
		t.Fatal("failed listener changed route health")
	}
}

func TestDiscordTUNProxyPreservesDelayedServerHello(t *testing.T) {
	discordVPNFallback.Store(false)
	for _, tc := range []struct {
		host string
		vpn  bool
	}{
		{host: "gateway.discord.gg"},
		{host: "c-hel01.example.discord.media", vpn: true},
	} {
		t.Run(tc.host, func(t *testing.T) {
			t.Parallel()
			const delay = 8100 * time.Millisecond
			upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, "ok")
			}))
			upstream.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				time.Sleep(delay)
				return nil, nil
			}}
			upstream.StartTLS()
			defer upstream.Close()
			dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
			}
			wrongDial := func(context.Context, string, string) (net.Conn, error) {
				return nil, errors.New("unexpected route")
			}
			dials := discordTunnelDials{direct: dial, vpn: wrongDial}
			if tc.vpn {
				dials.direct, dials.vpn = wrongDial, dial
			}
			server := newDiscordDirectServer(dials, slog.New(slog.DiscardHandler))
			server.StatsFile = ""
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			done := make(chan struct{})
			go func() {
				defer close(done)
				_ = server.Serve(ctx, listener)
			}()
			defer func() { cancel(); <-done }()
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			deadline, _ := ctx.Deadline()
			_ = conn.SetDeadline(deadline)
			target := net.JoinHostPort(tc.host, "443")
			if _, err := io.WriteString(conn, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
			if err != nil || response.StatusCode != http.StatusOK {
				t.Fatalf("CONNECT response = %v, %v", response, err)
			}
			config := upstream.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			config.ServerName = "127.0.0.1"
			client := tls.Client(conn, config)
			if err := client.HandshakeContext(ctx); err != nil {
				t.Fatalf("first TLS reply after %v was lost: %v", delay, err)
			}
		})
	}
}

func TestDiscordDirectProxyClearsHealthOnClose(t *testing.T) {
	defer discordVPNFallback.Store(false)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	p, err := startDiscordDirectProxy(t.Context(), netbind.Route{}, "127.0.0.1:0", logger, nil, nil)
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
