package main

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fitting-1c/evasion/internal/discordproxy"
	"github.com/fitting-1c/evasion/internal/tunnel"
)

type discordFakeTunnel struct {
	mu    sync.Mutex
	dials []string
	reply string
}

func (f *discordFakeTunnel) DialContext(_ context.Context, _, addr string) (net.Conn, error) {
	f.mu.Lock()
	f.dials = append(f.dials, addr)
	reply := f.reply
	f.mu.Unlock()
	client, peer := net.Pipe()
	go func() {
		defer peer.Close()
		buf := make([]byte, 64)
		_, _ = peer.Read(buf)
		_, _ = io.WriteString(peer, reply)
		_, _ = io.Copy(io.Discard, peer)
	}()
	return client, nil
}

func (f *discordFakeTunnel) Close() error { return nil }

func (f *discordFakeTunnel) dialed() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.dials)
}

type fakeDiscordRedirector struct {
	mu      sync.Mutex
	domains []string
}

func (f *fakeDiscordRedirector) SetDomains(domains []string) {
	f.mu.Lock()
	f.domains = slices.Clone(domains)
	f.mu.Unlock()
}

func (f *fakeDiscordRedirector) Observe(string, netip.Addr, time.Duration) {}
func (f *fakeDiscordRedirector) Active() bool                              { return true }
func (f *fakeDiscordRedirector) Close()                                    {}

func (f *fakeDiscordRedirector) snapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.domains)
}

func connectWatchProxy(t *testing.T, proxyAddr, target string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n"); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
	}
	if _, err := io.WriteString(conn, "ping"); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	buf := make([]byte, 32)
	n, err := reader.Read(buf)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	return string(buf[:n])
}

func TestDiscordWARPFallbackOnEmptyScanAndRecovery(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	tn := &discordFakeTunnel{reply: "warp!"}
	tr := &fakeDiscordRedirector{}
	direct := func(context.Context, string, string) (net.Conn, error) {
		client, peer := net.Pipe()
		go func() {
			defer peer.Close()
			buf := make([]byte, 64)
			_, _ = peer.Read(buf)
			_, _ = io.WriteString(peer, "direct!")
			_, _ = io.Copy(io.Discard, peer)
		}()
		return client, nil
	}

	reserve := newMetaReserve(ctx, dir, nil, direct, &fakePAC{}, "127.0.0.1:17659", logger)
	defer reserve.Close()
	reserve.open = func(context.Context) (metaDialer, error) { return tn, nil }
	reserve.probeHealth = func(context.Context, tunnel.TunnelDialer) error { return nil }
	reserve.setTransparent(tr)
	reserve.allowDiscord(discordWARPDomains)

	readyCh := make(chan struct{}, 4)
	reserve.ObserveDiscordReady(func() {
		select {
		case readyCh <- struct{}{}:
		default:
		}
	})

	picker := newDiscordAddrPicker(direct, logger)
	picker.settle()
	picker.lookup = func(_ context.Context, host string) ([]string, error) {
		if host == "discord.com" {
			return []string{"162.159.136.234"}, nil
		}
		return nil, nil
	}
	var allowDirect atomic.Bool
	picker.probe = func(_ context.Context, _ string) (string, bool) {
		if allowDirect.Load() {
			return "ok", true
		}
		return "timeout", false
	}
	picker.serves = func(context.Context, string, string) bool { return allowDirect.Load() }
	picker.onEmpty = func() { reserve.SetDiscord(true) }
	picker.onFound = func() { reserve.SetDiscord(false) }

	split := newHelloSplit(logger)
	var splitCalls atomic.Int32
	server := newDiscordWatchServer(nil, reserve, picker, discordproxy.DialContextFunc(direct), split, logger, nil)
	server.StatsFile = ""
	server.NoReply = 2 * time.Second
	server.SplitHello = func(string) bool { splitCalls.Add(1); return false }

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveDone := make(chan struct{})
	go func() { defer close(serveDone); _ = server.Serve(ctx, ln) }()
	defer func() { cancel(); <-serveDone }()

	// Before scan fails, Discord goes direct.
	if got := connectWatchProxy(t, ln.Addr().String(), "discord.com:443"); got != "direct!" {
		t.Fatalf("initial reply = %q, want direct!", got)
	}
	if reserve.DiscordOn() || metaTunneled("discord.com") {
		t.Fatal("Discord WARP reserve should be inactive before empty scan")
	}

	// Empty scan triggers Discord WARP reserve.
	if picker.scan(ctx) {
		t.Fatal("expected empty scan when all IPs are frozen")
	}
	select {
	case <-readyCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Discord WARP reserve to become ready")
	}

	if !reserve.DiscordOn() || !metaTunneled("gateway.discord.gg") {
		t.Fatal("expected Discord WARP reserve and metaTunneled to be active after empty scan")
	}
	if !slices.Contains(tr.snapshot(), "discord.com") {
		t.Fatalf("transparent redirect domains = %v, want discord.com included", tr.snapshot())
	}

	splitBefore := splitCalls.Load()
	if got := connectWatchProxy(t, ln.Addr().String(), "discord.com:443"); got != "warp!" {
		t.Fatalf("reply under WARP reserve = %q, want warp!", got)
	}
	if splitCalls.Load() != splitBefore {
		t.Fatal("SplitHello hook should be skipped for WARP-tunneled Discord connections")
	}
	if !slices.Contains(tn.dialed(), "discord.com:443") {
		t.Fatalf("WARP tunnel dials = %v, want discord.com:443", tn.dialed())
	}

	// When direct IPs recover, scan disables Discord WARP reserve.
	allowDirect.Store(true)
	if !picker.scan(ctx) {
		t.Fatal("expected scan to succeed once direct IPs recover")
	}
	if reserve.DiscordOn() || metaTunneled("discord.com") {
		t.Fatal("expected Discord WARP reserve to turn off after direct recovery")
	}
	if got := connectWatchProxy(t, ln.Addr().String(), "discord.com:443"); got != "direct!" {
		t.Fatalf("reply after direct recovery = %q, want direct!", got)
	}
}

func TestDiscordWARPPersistAndRestore(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	direct := (&net.Dialer{}).DialContext
	r1 := newMetaReserve(ctx, dir, nil, direct, &fakePAC{}, "127.0.0.1:17659", logger)
	r1.open = func(context.Context) (metaDialer, error) { return &discordFakeTunnel{reply: "warp!"}, nil }
	r1.probeHealth = func(context.Context, tunnel.TunnelDialer) error { return nil }
	r1.allowDiscord(discordWARPDomains)
	r1.SetDiscord(true)
	r1.Close()

	r2 := newMetaReserve(ctx, dir, nil, direct, &fakePAC{}, "127.0.0.1:17659", logger)
	defer r2.Close()
	r2.open = func(context.Context) (metaDialer, error) { return &discordFakeTunnel{reply: "warp!"}, nil }
	r2.probeHealth = func(context.Context, tunnel.TunnelDialer) error { return nil }
	r2.allowDiscord(discordWARPDomains)

	if !r2.DiscordOn() {
		t.Fatal("expected Discord WARP reserve to restore from persisted state")
	}
	r2.SetDiscord(false)
	if r2.DiscordOn() {
		t.Fatal("expected Discord WARP reserve to turn off")
	}

	r3 := newMetaReserve(ctx, dir, nil, direct, &fakePAC{}, "127.0.0.1:17659", logger)
	defer r3.Close()
	r3.allowDiscord(discordWARPDomains)
	if r3.DiscordOn() {
		t.Fatal("expected cleared Discord WARP state not to restore")
	}
}

func TestSeedCandidatesForDiscordDomains(t *testing.T) {
	got := seedCandidatesForDomains(discordWARPDomains)
	for _, want := range []string{"discord.com", "updates.discord.com", "gateway.discord.gg", "cdn.discordapp.com", "media.discordapp.net"} {
		if !slices.Contains(got, want) {
			t.Fatalf("seedCandidatesForDomains(discordWARPDomains) = %v, missing %q", got, want)
		}
	}
}
