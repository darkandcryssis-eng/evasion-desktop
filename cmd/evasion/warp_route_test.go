package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

type fakeWARP struct {
	dials       atomic.Int32
	fail        atomic.Bool
	failAddress string
	probes      atomic.Int32
}

type fakeWARPCandidate struct {
	endpoint string
	closed   bool
	onClose  func()
}

func (s *fakeWARPCandidate) Endpoint() string { return s.endpoint }

func (s *fakeWARPCandidate) Close() error {
	s.closed = true
	if s.onClose != nil {
		s.onClose()
	}
	return nil
}

func TestTelegramWARPPrefersOneSession(t *testing.T) {
	endpoints := []string{"192.0.2.1:2408", "192.0.2.2:500"}
	want := &fakeWARPCandidate{endpoint: endpoints[0]}
	calls := 0
	got, err := selectTelegramWARP(t.Context(), endpoints, 10, func(_ context.Context, selected []string, batch int) (*fakeWARPCandidate, error) {
		calls++
		if !slices.Equal(selected, endpoints[:1]) || batch != 1 {
			t.Fatalf("preferred route was not tested alone: %v, batch=%d", selected, batch)
		}
		return want, nil
	})
	if err != nil || got != want || calls != 1 || want.closed {
		t.Fatalf("single route should be used as is: got=%v err=%v calls=%d", got, err, calls)
	}
}

func TestTelegramWARPRetryDiscoversLateEndpoint(t *testing.T) {
	const saved = "162.159.195.1:2408"
	ordered := telegramWARPDiscoveryEndpoints(saved, nil, false)
	late, slow := ordered[len(ordered)-3], ordered[len(ordered)-1]
	exclude := map[string]struct{}{slow: {}}
	for _, retry := range []bool{false, true} {
		attempts := 0
		discovery := &fakeWARPCandidate{endpoint: late}
		fresh := &fakeWARPCandidate{endpoint: late}
		got, err := selectTelegramWARP(t.Context(), telegramWARPDiscoveryEndpoints(saved, exclude, retry), telegramCallWARPBatch,
			func(_ context.Context, selected []string, batch int) (*fakeWARPCandidate, error) {
				attempts++
				if attempts == 1 && !retry && selected[0] != saved {
					t.Fatalf("initial attempt did not start at the saved peer: %v", selected)
				}
				if attempts == 2 && selected[0] == slow {
					t.Fatal("retry promoted a recently failed peer")
				}
				limit := batch
				if !retry && attempts == 2 {
					limit *= 3
				}
				if slices.Contains(selected[:min(limit, len(selected))], late) {
					if !discovery.closed {
						return discovery, nil
					}
					return fresh, nil
				}
				return nil, context.DeadlineExceeded
			})
		if !retry && !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("first scan unexpectedly reached the late endpoint: %v", err)
		}
		if retry && (err != nil || got != fresh || !discovery.closed) {
			t.Fatalf("retry missed the reachable late endpoint: got %v, err %v", got, err)
		}
	}
}

func TestTelegramWARPReconnectsAfterDiscovery(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		endpoints := []string{"192.0.2.1:2408", "192.0.2.2:500", "192.0.2.3:1701"}
		discovery := &fakeWARPCandidate{endpoint: endpoints[1]}
		working := &fakeWARPCandidate{endpoint: endpoints[1]}
		if canceled {
			discovery.onClose = cancel
		}
		calls := 0
		got, err := selectTelegramWARP(ctx, endpoints, 10, func(_ context.Context, selected []string, batch int) (*fakeWARPCandidate, error) {
			calls++
			switch calls {
			case 1:
				if batch != 1 || !slices.Equal(selected, endpoints[:1]) {
					t.Fatalf("wrong initial candidate: %v/%d", selected, batch)
				}
				return nil, errors.New("preferred endpoint unavailable")
			case 2:
				want := []string{endpoints[1], endpoints[2], endpoints[0]}
				if batch != 10 || !slices.Equal(selected, want) {
					t.Fatalf("wrong discovery candidates: %v/%d", selected, batch)
				}
				return discovery, nil
			case 3:
				if !discovery.closed || batch != 1 || !slices.Equal(selected, endpoints[1:2]) {
					t.Fatalf("fresh session started before discovery was closed: %v/%d", selected, batch)
				}
				return working, nil
			default:
				t.Fatalf("unexpected extra call: %d", calls)
				return nil, nil
			}
		})
		cancel()
		if !discovery.closed {
			t.Fatal("discovery session leaked")
		}
		if canceled {
			if !errors.Is(err, context.Canceled) || got != nil || calls != 2 {
				t.Fatalf("opened a session after cancellation: got=%v err=%v calls=%d", got, err, calls)
			}
		} else if err != nil || got != working || calls != 3 || working.closed {
			t.Fatalf("unexpected final session: got=%v err=%v calls=%d", got, err, calls)
		}
	}
}

func (f *fakeWARP) DialContext(_ context.Context, _ string, address string) (net.Conn, error) {
	f.dials.Add(1)
	if address == warpProbeAddr {
		f.probes.Add(1)
	}
	if f.fail.Load() || address == f.failAddress {
		return nil, errors.New("tunnel down")
	}
	a, b := net.Pipe()
	_ = b.Close()
	return a, nil
}
func (f *fakeWARP) Close() error { return nil }

func newTestWARPRoute(direct func(context.Context, string, string) (net.Conn, error), tn *fakeWARP, opened *atomic.Int32) *warpRoute {
	r := newWARPRoute("", direct, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.open = func(context.Context) (warpDialer, error) {
		opened.Add(1)
		return tn, nil
	}
	return r
}

func waitTunnel(t *testing.T, r *warpRoute) {
	t.Helper()
	for range 200 {
		r.mu.Lock()
		ready := r.tunnel != nil
		r.mu.Unlock()
		if ready {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("туннель не поднят")
}

func TestWARPRouteTakesUnreachableHost(t *testing.T) {
	var direct, opened atomic.Int32
	tn := &fakeWARP{}
	r := newTestWARPRoute(func(context.Context, string, string) (net.Conn, error) {
		direct.Add(1)
		return nil, &net.OpError{Op: "dial", Err: errors.New("i/o timeout")}
	}, tn, &opened)
	ctx := context.Background()
	if _, err := r.Dial(ctx, "tcp", "images-ext-1.discordapp.net:443"); err == nil {
		t.Fatal("первый отказ не должен уводить узел в туннель")
	}
	if opened.Load() != 0 {
		t.Fatal("туннель поднят после одного отказа")
	}
	_, _ = r.Dial(ctx, "tcp", "images-ext-1.discordapp.net:443")
	waitTunnel(t, r)
	conn, err := r.Dial(ctx, "tcp", "images-ext-1.discordapp.net:443")
	if err != nil {
		t.Fatalf("узел не пошёл через туннель: %v", err)
	}
	_ = conn.Close()
	if direct.Load() != 2 || tn.dials.Load() != 1 {
		t.Fatalf("прямых соединений %d, через туннель %d", direct.Load(), tn.dials.Load())
	}
	// Другой узел туннель не трогает.
	_, _ = r.Dial(ctx, "tcp", "discord.com:443")
	if tn.dials.Load() != 1 {
		t.Fatal("в туннель ушёл узел без срывов")
	}
}

func TestWARPRouteIgnoresDNSAndReturnsAfterTTL(t *testing.T) {
	var opened atomic.Int32
	tn := &fakeWARP{}
	failing := atomic.Bool{}
	r := newTestWARPRoute(func(context.Context, string, string) (net.Conn, error) {
		if failing.Load() {
			return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
		}
		a, b := net.Pipe()
		_ = b.Close()
		return a, nil
	}, tn, &opened)
	now := time.Now()
	r.now = func() time.Time { return now }
	ctx := context.Background()
	failing.Store(true)
	for range 5 {
		_, _ = r.Dial(ctx, "tcp", "telemetry.discord.com:443")
	}
	if opened.Load() != 0 {
		t.Fatal("ошибка DNS увела узел в туннель")
	}
	failing.Store(false)
	for i := range warpFailLimit {
		now = now.Add(warpStallGap + time.Second)
		r.Stall(ctx, "cdn.discordapp.com")
		if i < warpFailLimit-1 && opened.Load() != 0 {
			t.Fatalf("туннель поднят после %d зависаний", i+1)
		}
	}
	waitTunnel(t, r)
	if conn, err := r.Dial(ctx, "tcp", "cdn.discordapp.com:443"); err != nil || tn.dials.Load() != 1 {
		t.Fatalf("узел после зависаний не пошёл через туннель: %v", err)
	} else {
		_ = conn.Close()
	}
	now = now.Add(warpHostTTL + time.Second)
	if conn, err := r.Dial(ctx, "tcp", "cdn.discordapp.com:443"); err != nil || tn.dials.Load() != 1 {
		t.Fatalf("после срока узел не вернулся на прямой путь: %v", err)
	} else {
		_ = conn.Close()
	}
}

func TestWARPRouteFallsBackWhenTunnelBroken(t *testing.T) {
	var opened atomic.Int32
	tn := &fakeWARP{}
	r := newTestWARPRoute(func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		_ = b.Close()
		return a, nil
	}, tn, &opened)
	now := time.Now()
	r.now = func() time.Time { return now }
	ctx := context.Background()
	for range warpFailLimit {
		now = now.Add(warpStallGap + time.Second)
		r.Stall(ctx, "gateway.discord.gg")
	}
	waitTunnel(t, r)
	tn.fail.Store(true)
	for range warpBrokenDials {
		conn, err := r.Dial(ctx, "tcp", "gateway.discord.gg:443")
		if err != nil {
			t.Fatalf("при отказе туннеля соединение должно идти напрямую: %v", err)
		}
		_ = conn.Close()
	}
	r.mu.Lock()
	dropped := r.tunnel == nil
	r.mu.Unlock()
	if !dropped {
		t.Fatal("сломанный туннель не сброшен")
	}
}

func TestWARPRouteKeepsHealthyTunnelAfterDiscordDialFailures(t *testing.T) {
	ctx := context.Background()
	tn := &fakeWARP{failAddress: "gateway.discord.gg:443"}
	var opened atomic.Int32
	r := newTestWARPRoute(func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("direct dial failed")
	}, tn, &opened)
	defer r.Close()
	r.Force(ctx, "gateway.discord.gg")
	waitTunnel(t, r)
	for range warpBrokenDials {
		if _, err := r.Dial(ctx, "tcp", tn.failAddress); err == nil {
			t.Fatal("expected Discord dial to fail")
		}
	}
	conn, err := spotifyDialer(ctx, r, nil)(ctx, "tcp", "api.spotify.com:443")
	if err != nil {
		t.Fatalf("Discord dial failures took down Spotify: %v", err)
	}
	_ = conn.Close()
	if opened.Load() != 1 || tn.probes.Load() == 0 {
		t.Fatalf("expected one session and a health check: opened=%d probes=%d", opened.Load(), tn.probes.Load())
	}
}

func TestWARPPortsPutSavedFirst(t *testing.T) {
	ports := warpPorts("162.159.192.1:4500")
	if ports[0] != 4500 || len(ports) != len(warpPorts("engage.cloudflareclient.com:2408")) {
		t.Fatalf("порядок портов: %v", ports[:3])
	}
}

// Узел, ушедший в туннель, после перезапуска сразу идёт через WARP: туннель
// поднимается заранее, первое соединение не ждёт новых срывов.
func TestWARPRouteRemembersTunneledHostsAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	direct := func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("direct must not be used")
	}
	first := newWARPRoute(dir, direct, logger)
	first.open = func(context.Context) (warpDialer, error) { return &fakeWARP{}, nil }
	first.Force(context.Background(), "gateway.discord.gg")

	var opened atomic.Int32
	tn := &fakeWARP{}
	second := newWARPRoute(dir, direct, logger)
	second.open = func(context.Context) (warpDialer, error) { opened.Add(1); return tn, nil }
	second.Prewarm(context.Background())
	waitTunnel(t, second)
	conn, err := second.Dial(context.Background(), "tcp", "gateway.discord.gg:443")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if opened.Load() != 1 || tn.dials.Load() != 1 {
		t.Fatalf("opened=%d tunnel dials=%d", opened.Load(), tn.dials.Load())
	}
	// Истёкший срок не восстанавливается.
	third := newWARPRoute(dir, direct, logger)
	third.now = func() time.Time { return time.Now().Add(warpHostTTL + time.Minute) }
	third.hosts = map[string]*warpHost{}
	third.restore()
	if len(third.hosts) != 0 {
		t.Fatal("expired host restored")
	}
}
