package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fitting-1c/evasion/internal/tunnel"
	"github.com/fitting-1c/evasion/internal/tunnel/masquetest"
	"github.com/fitting-1c/evasion/internal/warp"
)

// useMasqueServer направляет MASQUE на местный узел и подменяет перевод
// устройства на MASQUE: он отдаёт запись, привязанную к узлу.
func useMasqueServer(t *testing.T, srv *masquetest.Server) *atomic.Int32 {
	t.Helper()
	prevOpen, prevEnroll := openMasqueTunnel, warpEnrollMasque
	prevRoots := masqueProbeRoots
	masqueProbeRoots = masquetest.TraceRoots()
	openMasqueTunnel = func(ctx context.Context, opts tunnel.MasqueOptions) (*tunnel.Tunnel, error) {
		opts.Endpoint = srv.Addr
		return tunnel.OpenMasque(ctx, opts)
	}
	var enrolled atomic.Int32
	warpEnrollMasque = func(_ context.Context, _ *http.Client, base *warp.Account) (*warp.MasqueAccount, error) {
		enrolled.Add(1)
		m := srv.Account(t)
		m.DeviceID = base.DeviceID
		return m, nil
	}
	t.Cleanup(func() {
		openMasqueTunnel, warpEnrollMasque = prevOpen, prevEnroll
		masqueProbeRoots = prevRoots
	})
	return &enrolled
}

func TestMasqueStateFileName(t *testing.T) {
	if got := masqueStateFile(discordVoiceWARPSpareFile); got != "warp-discord-voice-2-masque.json" {
		t.Fatal(got)
	}
	for _, f := range []string{albionWARPStateFile, discordVoiceWARPStateFile, discordVoiceWARPSpareFile, metaWARPStateFile, telegramCallWARPStateFile} {
		if !strings.HasSuffix(masqueStateFile(f), "-masque.json") {
			t.Fatal(f)
		}
	}
}

func TestWARPAPIRetriesWithFallbackDialer(t *testing.T) {
	calls := 0
	got, err := withWARPAPI(t.Context(), 3, func(_ context.Context, c *http.Client) (bool, error) {
		calls++
		fallback := c.Transport.(*http.Transport).DialContext != nil
		if !fallback {
			return false, errors.New("DNS unavailable")
		}
		return true, nil
	})
	if err != nil || !got || calls != 2 {
		t.Fatalf("fallback=%v, calls=%d, err=%v", got, calls, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	_, err = withWARPAPI(ctx, 3, func(_ context.Context, _ *http.Client) (bool, error) {
		cancel()
		return false, ctx.Err()
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled registration returned %v", err)
	}
}

func TestMasqueAccountForUsesPoolThenSaves(t *testing.T) {
	srv := masquetest.Start(t)
	enrolled := useMasqueServer(t, srv)
	dir := t.TempDir()
	putPoolAccount(t, dir, "1.json", testWARPAccount(t, "from-pool"))
	stubWARPRegister(t, func(context.Context, *http.Client) (*warp.Account, error) {
		t.Fatal("регистрация при непустом запасе")
		return nil, nil
	})
	m, err := masqueAccountFor(context.Background(), dir, metaWARPStateFile)
	if err != nil || m.DeviceID != "from-pool" {
		t.Fatalf("m=%+v err=%v", m, err)
	}
	// Второй раз берётся сохранённое устройство, без нового перевода.
	if _, err := masqueAccountFor(context.Background(), dir, metaWARPStateFile); err != nil || enrolled.Load() != 1 {
		t.Fatalf("err=%v переводов=%d", err, enrolled.Load())
	}
	st, err := os.Stat(filepath.Join(dir, masqueStateFile(metaWARPStateFile)))
	if err != nil || (os.PathSeparator == '/' && st.Mode().Perm()&0077 != 0) {
		t.Fatalf("файл устройства MASQUE: %v %v", st, err)
	}
}

func TestMasqueAccountForRegistersAndReportsFailures(t *testing.T) {
	srv := masquetest.Start(t)
	useMasqueServer(t, srv)
	dir := t.TempDir()
	var calls atomic.Int32
	stubWARPRegister(t, func(context.Context, *http.Client) (*warp.Account, error) {
		if calls.Add(1) == 1 {
			return nil, errors.New("timeout")
		}
		return testWARPAccount(t, "fresh"), nil
	})
	if m, err := masqueAccountFor(context.Background(), dir, albionWARPStateFile); err != nil || m.DeviceID != "fresh" || calls.Load() != 2 {
		t.Fatalf("m=%+v err=%v попыток=%d", m, err, calls.Load())
	}

	stubWARPRegister(t, func(context.Context, *http.Client) (*warp.Account, error) { return nil, errors.New("closed") })
	if _, err := masqueAccountFor(context.Background(), t.TempDir(), albionWARPStateFile); !errors.Is(err, errWARPRegister) {
		t.Fatalf("регистрация: %v", err)
	}

	stubWARPRegister(t, func(context.Context, *http.Client) (*warp.Account, error) { return testWARPAccount(t, "x"), nil })
	warpEnrollMasque = func(context.Context, *http.Client, *warp.Account) (*warp.MasqueAccount, error) {
		return nil, errors.New("403")
	}
	if _, err := masqueAccountFor(context.Background(), t.TempDir(), albionWARPStateFile); err == nil || errors.Is(err, errWARPRegister) {
		t.Fatalf("перевод на MASQUE: %v", err)
	}

	blocked := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocked, nil, 0600); err != nil {
		t.Fatal(err)
	}
	useMasqueServer(t, srv)
	if _, err := masqueAccountFor(context.Background(), blocked, albionWARPStateFile); err == nil {
		t.Fatal("запись в недоступную папку")
	}
}

func TestOpenMasqueWARPMarksProven(t *testing.T) {
	srv := masquetest.Start(t)
	useMasqueServer(t, srv)
	stubWARPRegister(t, func(context.Context, *http.Client) (*warp.Account, error) { return testWARPAccount(t, "m"), nil })
	dir := t.TempDir()
	tn, err := openMasqueWARP(context.Background(), dir, metaWARPStateFile, quietLog)
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
	if tn.Transport() != "masque" || !masqueProven(dir) {
		t.Fatalf("transport=%q proven=%v", tn.Transport(), masqueProven(dir))
	}

	srv.SetStatus(http.StatusForbidden)
	if _, err := openMasqueWARP(context.Background(), dir, metaWARPStateFile, quietLog); err == nil {
		t.Fatal("отказ узла принят")
	}
	if masqueProven(dir) {
		t.Fatal("отметка MASQUE осталась после отказа")
	}
}

func TestOpenMasqueWARPChecksTraffic(t *testing.T) {
	srv := masquetest.Start(t)
	useMasqueServer(t, srv)
	stubWARPRegister(t, func(context.Context, *http.Client) (*warp.Account, error) { return testWARPAccount(t, "m"), nil })
	dir := t.TempDir()
	setMasqueProven(dir, true)
	// Узел принимает подключение, но обрывает его сразу: проба трафика не пройдёт.
	prev := openMasqueTunnel
	openMasqueTunnel = func(ctx context.Context, opts tunnel.MasqueOptions) (*tunnel.Tunnel, error) {
		tn, err := prev(ctx, opts)
		if err == nil {
			srv.SetStatus(http.StatusForbidden)
			srv.DropSession()
		}
		return tn, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := openMasqueWARP(ctx, dir, metaWARPStateFile, quietLog); err == nil {
		t.Fatal("туннель без трафика принят")
	}
	if masqueProven(dir) {
		t.Fatal("отметка MASQUE осталась")
	}
	if _, err := openMasqueWARP(ctx, filepath.Join(t.TempDir(), "missing", "\x00"), metaWARPStateFile, quietLog); err == nil {
		t.Fatal("битая папка состояния")
	}
}

func TestOpenUDPWARPStartsWithProvenMasque(t *testing.T) {
	srv := masquetest.Start(t)
	useMasqueServer(t, srv)
	dir := t.TempDir()
	if err := saveMasqueAccount(filepath.Join(dir, masqueStateFile(albionWARPStateFile)), srv.Account(t)); err != nil {
		t.Fatal(err)
	}
	setMasqueProven(dir, true)
	stubWARPRegister(t, func(context.Context, *http.Client) (*warp.Account, error) {
		t.Error("WireGuard пробовался раньше проверенного MASQUE")
		return nil, errors.New("no")
	})
	tn, err := openUDPWARP(context.Background(), dir, albionWARPStateFile, albionWARPProfileFile, quietLog)
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
	if tn.Transport() != "masque" {
		t.Fatal(tn.Transport())
	}
}

func TestOpenUDPWARPFallsBackToMasqueWhenWireGuardCannotRegister(t *testing.T) {
	srv := masquetest.Start(t)
	useMasqueServer(t, srv)
	dir := t.TempDir()
	if err := saveMasqueAccount(filepath.Join(dir, masqueStateFile(metaWARPStateFile)), srv.Account(t)); err != nil {
		t.Fatal(err)
	}
	stubWARPRegister(t, func(context.Context, *http.Client) (*warp.Account, error) { return nil, errors.New("closed") })
	tn, err := openUDPWARP(context.Background(), dir, metaWARPStateFile, metaWARPProfile, quietLog)
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
	if tn.Transport() != "masque" || !masqueProven(dir) {
		t.Fatalf("transport=%q", tn.Transport())
	}
}

func TestOpenUDPWARPReportsBothTransports(t *testing.T) {
	srv := masquetest.Start(t)
	useMasqueServer(t, srv)
	srv.SetStatus(http.StatusForbidden)
	dir := t.TempDir()
	if err := saveMasqueAccount(filepath.Join(dir, masqueStateFile(metaWARPStateFile)), srv.Account(t)); err != nil {
		t.Fatal(err)
	}
	setMasqueProven(dir, true)
	stubWARPRegister(t, func(context.Context, *http.Client) (*warp.Account, error) { return nil, errors.New("closed") })
	_, err := openUDPWARP(context.Background(), dir, metaWARPStateFile, metaWARPProfile, quietLog)
	if !errors.Is(err, errWARPRegister) || !strings.Contains(err.Error(), "MASQUE") {
		t.Fatalf("err=%v", err)
	}
	if masqueProven(dir) {
		t.Fatal("отметка MASQUE осталась")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	setMasqueProven(dir, true)
	if _, err := openUDPWARP(ctx, dir, metaWARPStateFile, metaWARPProfile, quietLog); err == nil {
		t.Fatal("отменённый запуск")
	}
}

type fakeTGTunnel struct{ name string }

func (f *fakeTGTunnel) ListenUDP(bool) (net.PacketConn, error) { return nil, errors.New("fake") }
func (f *fakeTGTunnel) Endpoint() string                       { return f.name }
func (f *fakeTGTunnel) Close() error                           { return nil }

func TestMasqueFallbackOrderAndRateLimit(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1000, 0)
	var masqueCalls, wgCalls int
	masqueOK := true
	f := newMasqueFallback(dir, telegramCallWARPStateFile)
	f.now = func() time.Time { return now }
	f.open = func(context.Context, string, string, *slog.Logger) (*tunnel.Tunnel, error) {
		masqueCalls++
		if masqueOK {
			return &tunnel.Tunnel{}, nil
		}
		return nil, errors.New("masque down")
	}
	wgErr := errors.New("wg down")
	wg := func(ok bool) func() (tgUDPTunnel, error) {
		return func() (tgUDPTunnel, error) {
			wgCalls++
			if ok {
				return &fakeTGTunnel{name: "wg"}, nil
			}
			return nil, wgErr
		}
	}
	ctx := context.Background()

	// WireGuard работает — MASQUE не трогается.
	if tn, err := f.wrap(ctx, wg(true), quietLog); err != nil || tn.Endpoint() != "wg" || masqueCalls != 0 {
		t.Fatalf("tn=%v err=%v masque=%d", tn, err, masqueCalls)
	}
	// WireGuard упал — MASQUE пробуется.
	if tn, err := f.wrap(ctx, wg(false), quietLog); err != nil || tn == nil || masqueCalls != 1 {
		t.Fatalf("tn=%v err=%v masque=%d", tn, err, masqueCalls)
	}
	// Сразу снова — не чаще раза в warpMasqueRetry.
	masqueOK = false
	if _, err := f.wrap(ctx, wg(false), quietLog); !errors.Is(err, wgErr) || masqueCalls != 1 {
		t.Fatalf("err=%v masque=%d", err, masqueCalls)
	}
	now = now.Add(warpMasqueRetry)
	if _, err := f.wrap(ctx, wg(false), quietLog); !errors.Is(err, wgErr) || !strings.Contains(err.Error(), "masque down") || masqueCalls != 2 {
		t.Fatalf("err=%v masque=%d", err, masqueCalls)
	}
	// Проверенный MASQUE идёт первым и без ограничения.
	setMasqueProven(dir, true)
	masqueOK = true
	wgCalls = 0
	if tn, err := f.wrap(ctx, wg(true), quietLog); err != nil || masqueCalls != 3 || wgCalls != 0 {
		t.Fatalf("tn=%v err=%v masque=%d wg=%d", tn, err, masqueCalls, wgCalls)
	}
	masqueOK = false
	if tn, err := f.wrap(ctx, wg(true), quietLog); err != nil || tn.Endpoint() != "wg" || masqueCalls != 4 {
		t.Fatalf("tn=%v err=%v masque=%d", tn, err, masqueCalls)
	}
	if _, err := f.wrap(ctx, wg(false), quietLog); err == nil || masqueCalls != 6 {
		t.Fatalf("err=%v masque=%d", err, masqueCalls)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := f.wrap(cctx, wg(false), quietLog); err == nil || masqueCalls != 7 {
		t.Fatalf("отменённый: err=%v masque=%d", err, masqueCalls)
	}
}
