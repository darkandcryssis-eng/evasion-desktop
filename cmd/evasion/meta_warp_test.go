package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fitting-1c/evasion/internal/tunnel"
)

func TestMetaReserveStatus(t *testing.T) {
	now := time.Now()
	r := metaReserve{
		now:     func() time.Time { return now },
		domains: []string{"instagram.com", "threads.com"},
		stalls: map[string][]time.Time{
			"instagram.com": {now.Add(-6 * time.Minute), now.Add(-time.Minute), now},
			"threads.com":   {now},
		},
		until: map[string]time.Time{},
	}
	if got := r.statusLocked(); got.State != "waiting_threshold" || got.Stalls != 2 || got.Threshold != 3 || got.WindowSec != 300 {
		t.Fatalf("wrong per-domain window: %+v", got)
	}
	r.until["threads.com"] = now.Add(time.Hour)
	r.blocked = true
	if got := r.statusLocked(); got.State != "foreign_proxy" {
		t.Fatalf("wrong blocked state: %+v", got)
	}
	r.blocked = false
	r.retryAt = now.Add(time.Minute)
	r.failureReason = metaOpenFailure(errors.Join(errWARPRegister, context.DeadlineExceeded))
	if got := r.statusLocked(); got.State != "tunnel_failed" || got.Reason != "registration_timeout" || !got.RetryAt.Equal(r.retryAt) {
		t.Fatalf("wrong backoff state: %+v", got)
	}
	r.tunnel, r.installed = &fakeMetaTunnel{}, true
	if got := r.statusLocked(); got.State != "active" || got.Reason != "" || !got.RetryAt.IsZero() {
		t.Fatalf("wrong active state: %+v", got)
	}
}

func TestSiteReserveStartsWhenDiscordPortIsBusy(t *testing.T) {
	busy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if p, err := startDiscordWatchProxy(t.Context(), busy.Addr().String(), logger, nil, nil, nil); err == nil {
		p.Close()
		t.Fatal("Discord proxy unexpectedly acquired the occupied port")
	}
	reserve, stop, err := startSiteReserve(t.Context(), "127.0.0.1:0", t.TempDir(), []string{"instagram.com"}, []string{"youtube.com"}, false, &fakePAC{}, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	data, err := os.ReadFile(filepath.Join(filepath.Dir(reserve.file), metaStatusFile))
	if err != nil {
		t.Fatalf("initial reserve status unavailable at startup: %v", err)
	}
	var status metaReserveStatus
	if err := json.Unmarshal(data, &status); err != nil || status.State != "waiting_threshold" {
		t.Fatalf("initial reserve status = %+v, %v", status, err)
	}
	if reserve.domain("www.instagram.com") == "" || !reserve.youtubeDomain("www.youtube.com") {
		t.Fatal("site reserve did not register both services")
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+reserve.listen+"/proxy.pac", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Timeout: time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "FindProxyForURL") {
		t.Fatalf("PAC response = %s, %q, %v", resp.Status, body, err)
	}
}

func TestObservationSkipsSavedSiteReserve(t *testing.T) {
	dir := t.TempDir()
	saved, err := json.Marshal(map[string]time.Time{"instagram.com": time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, metaHostsFile), saved, 0o600); err != nil {
		t.Fatal(err)
	}
	pac := &fakePAC{}
	reserve, stop, err := startSiteReserve(t.Context(), "127.0.0.1:0", dir, []string{"instagram.com"}, nil, true, pac, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if reserve != nil {
		t.Fatal("observation mode started a reserve that can restore the saved PAC")
	}
}

type fakePAC struct {
	mu  sync.Mutex
	cur internetSettings
}

func (f *fakePAC) Snapshot() (internetSettings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cur, nil
}
func (f *fakePAC) SetAutoConfigURL(u string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cur.AutoConfigURL = u
	return nil
}
func (f *fakePAC) Notify() error { return nil }

type fakeMetaTunnel struct {
	mu     sync.Mutex
	dials  []string
	closed bool
	dead   bool
}

func (f *fakeMetaTunnel) DialContext(_ context.Context, _, addr string) (net.Conn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dials = append(f.dials, addr)
	if f.dead {
		return nil, errors.New("туннель молчит")
	}
	a, b := net.Pipe()
	_ = b.Close()
	return a, nil
}
func (f *fakeMetaTunnel) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

var errMetaDirect = errors.New("direct")

func newTestMeta(t *testing.T, pac *fakePAC, tn *fakeMetaTunnel) (*metaReserve, *time.Time) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	direct := func(context.Context, string, string) (net.Conn, error) { return nil, errMetaDirect }
	r := newMetaReserve(ctx, t.TempDir(), []string{"instagram.com", "threads.com", "cdninstagram.com"}, direct, pac, "127.0.0.1:1", slog.New(slog.NewTextHandler(io.Discard, nil)))
	now := time.Unix(1_700_000_000, 0)
	r.now = func() time.Time { return now }
	r.open = func(context.Context) (metaDialer, error) { return tn, nil }
	r.probeHealth = func(ctx context.Context, tn tunnel.TunnelDialer) error {
		conn, err := tn.DialContext(ctx, "tcp", "1.1.1.1:443")
		if err == nil {
			_ = conn.Close()
		}
		return err
	}
	t.Cleanup(func() { r.Close(); youtubeFlakyQuiet.Store(0) })
	return r, &now
}

func waitMeta(t *testing.T, ok func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("условие не наступило")
}

func TestMetaReserveOnlyGroupDomains(t *testing.T) {
	pac, tn := &fakePAC{}, &fakeMetaTunnel{}
	r, _ := newTestMeta(t, pac, tn)
	for i := 0; i < metaStallLimit*3; i++ {
		r.Stall("example.com")
		r.Stall("notinstagram.com")
		r.Stall("discord.com")
		r.Stall("www.youtube.com")
	}
	if got := r.tunneled(); len(got) != 0 {
		t.Fatalf("посторонние домены в резерве: %v", got)
	}
	for i := 0; i < metaStallLimit-1; i++ {
		r.Stall("scontent.cdninstagram.com")
	}
	if got := r.tunneled(); len(got) != 0 {
		t.Fatalf("резерв включился раньше порога: %v", got)
	}
	r.Stall("scontent.cdninstagram.com")
	waitMeta(t, func() bool { s, _ := pac.Snapshot(); return strings.HasPrefix(s.AutoConfigURL, r.prefix) })
	if got := r.tunneled(); len(got) != 3 {
		t.Fatalf("резерв: %v", got)
	}
	script := r.PAC()
	if !strings.Contains(script, `"cdninstagram.com"`) || !strings.Contains(script, `"threads.com"`) || strings.Contains(script, "example.com") || strings.Contains(script, "discord") {
		t.Fatalf("сценарий: %s", script)
	}
	if conn, err := r.Dial(context.Background(), "tcp", "scontent.cdninstagram.com:443"); err != nil {
		t.Fatalf("домен резерва не пошёл через туннель: %v", err)
	} else {
		_ = conn.Close()
	}
	for _, addr := range []string{"example.com:443", "discord.com:443", "www.youtube.com:443", "evilcdninstagram.com:443", "instagram.com.evil.net:443"} {
		if _, err := r.Dial(context.Background(), "tcp", addr); !errors.Is(err, errMetaDirect) {
			t.Fatalf("%s ушёл не прямым путём: %v", addr, err)
		}
	}
	if len(tn.dials) != 1 {
		t.Fatalf("через туннель прошло: %v", tn.dials)
	}
}

func TestMetaReserveExpires(t *testing.T) {
	pac, tn := &fakePAC{}, &fakeMetaTunnel{}
	r, now := newTestMeta(t, pac, tn)
	for i := 0; i < metaStallLimit; i++ {
		r.Stall("www.threads.com")
	}
	waitMeta(t, func() bool { s, _ := pac.Snapshot(); return s.AutoConfigURL != "" })
	*now = now.Add(metaHostTTL + time.Second)
	if _, err := r.Dial(context.Background(), "tcp", "www.threads.com:443"); !errors.Is(err, errMetaDirect) {
		t.Fatalf("после срока домен не вернулся на прямой путь: %v", err)
	}
	waitMeta(t, func() bool { s, _ := pac.Snapshot(); return s.AutoConfigURL == "" })
}

func TestMetaReserveStallWindow(t *testing.T) {
	r, now := newTestMeta(t, &fakePAC{}, &fakeMetaTunnel{})
	for i := 0; i < metaStallLimit*2; i++ {
		r.Stall("instagram.com")
		*now = now.Add(metaStallWindow)
	}
	if got := r.tunneled(); len(got) != 0 {
		t.Fatalf("редкие зависания включили резерв: %v", got)
	}
}

func TestMetaReserveKeepsForeignProxy(t *testing.T) {
	pac := &fakePAC{cur: internetSettings{AutoConfigURL: "http://corp/proxy.pac"}}
	r, _ := newTestMeta(t, pac, &fakeMetaTunnel{})
	for i := 0; i < metaStallLimit; i++ {
		r.Stall("instagram.com")
	}
	waitMeta(t, func() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.blocked })
	if s, _ := pac.Snapshot(); s.AutoConfigURL != "http://corp/proxy.pac" {
		t.Fatalf("чужой сценарий изменён: %q", s.AutoConfigURL)
	}
	r.Close()
	if s, _ := pac.Snapshot(); s.AutoConfigURL != "http://corp/proxy.pac" {
		t.Fatalf("чужой сценарий снят при выходе: %q", s.AutoConfigURL)
	}
}

func TestMetaReserveInstallsAfterForeignProxyGone(t *testing.T) {
	pac := &fakePAC{cur: internetSettings{ProxyEnable: 1, ProxyServer: "127.0.0.1:10809"}}
	r, _ := newTestMeta(t, pac, &fakeMetaTunnel{})
	r.foreignRetry = 10 * time.Millisecond
	for i := 0; i < metaStallLimit; i++ {
		r.Stall("instagram.com")
	}
	waitMeta(t, func() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.blocked })
	if s, _ := pac.Snapshot(); s.AutoConfigURL != "" {
		t.Fatalf("сценарий поставлен поверх чужого прокси: %q", s.AutoConfigURL)
	}
	r.mu.Lock()
	up := r.tunnel != nil || r.opening
	r.mu.Unlock()
	if up {
		t.Fatal("туннель поднят при чужом прокси")
	}
	pac.mu.Lock()
	pac.cur.ProxyEnable = 0
	pac.mu.Unlock()
	waitMeta(t, func() bool { s, _ := pac.Snapshot(); return strings.HasPrefix(s.AutoConfigURL, r.prefix) })
}

func TestMetaReserveRestoreAndClose(t *testing.T) {
	pac, tn := &fakePAC{}, &fakeMetaTunnel{}
	r, _ := newTestMeta(t, pac, tn)
	for i := 0; i < metaStallLimit; i++ {
		r.Stall("instagram.com")
	}
	waitMeta(t, func() bool { s, _ := pac.Snapshot(); return s.AutoConfigURL != "" })
	r.Close()
	if s, _ := pac.Snapshot(); s.AutoConfigURL != "" || !tn.closed {
		t.Fatalf("после выхода остались сценарий %q или туннель", s.AutoConfigURL)
	}
}

func TestMetaReserveDomains(t *testing.T) {
	groups := map[string][]string{"instagram": {"instagram.com", "threads.com"}, "discord": {"discord.com"}, "video": {"youtube.com"}}
	if got := metaReserveDomains(groups, nil); len(got) != 2 {
		t.Fatalf("все группы: %v", got)
	}
	if got := metaReserveDomains(groups, []string{"discord", "video"}); len(got) != 0 {
		t.Fatalf("Instagram выключен, а домены есть: %v", got)
	}
}

func TestMetaReserveQuietsYouTubeFlaky(t *testing.T) {
	youtubeFlakyQuiet.Store(0)
	t.Cleanup(func() { youtubeFlakyQuiet.Store(0) })
	pac := &fakePAC{}
	r, _ := newTestMeta(t, pac, &fakeMetaTunnel{})
	if metaTunneled("www.threads.com") {
		t.Fatal("домен в резерве до срывов")
	}
	for i := 0; i < metaStallLimit; i++ {
		r.Stall("www.threads.com")
	}
	waitMeta(t, func() bool { s, _ := pac.Snapshot(); return s.AutoConfigURL != "" })
	if !metaTunneled("www.instagram.com") || metaTunneled("www.youtube.com") {
		t.Fatal("в резерве должна быть только группа Instagram")
	}
	p := &youtubeMux{liveHellos: 90, liveRetx: 65, liveStalls: 30}
	if _, _, bad := p.flaky(); bad {
		t.Fatal("всплеск после смены сценария прокси засчитан как плохой профиль")
	}
	youtubeFlakyQuiet.Store(0)
	p.liveHellos, p.liveRetx, p.liveStalls = 90, 65, 30
	p.flaky()
	p.liveHellos, p.liveRetx, p.liveStalls = 90, 65, 30
	if _, _, bad := p.flaky(); !bad {
		t.Fatal("вне паузы плохой профиль не замечен")
	}
}

func TestMetaReserveYouTubeOnlyOnRequest(t *testing.T) {
	pac, tn := &fakePAC{}, &fakeMetaTunnel{}
	r, _ := newTestMeta(t, pac, tn)
	r.allowYouTube([]string{"youtube.com", "googlevideo.com", "ytimg.com"})
	for i := 0; i < metaStallLimit*3; i++ {
		r.Stall("www.youtube.com")
	}
	if got := r.tunneled(); len(got) != 0 || metaTunneled("www.youtube.com") {
		t.Fatalf("срывы YouTube увели его в резерв без автоподбора: %v", got)
	}
	if _, err := r.Dial(context.Background(), "tcp", "www.youtube.com:443"); !errors.Is(err, errMetaDirect) {
		t.Fatalf("YouTube ушёл не прямым путём до решения автоподбора: %v", err)
	}
	if checks := r.MeasureYouTube(context.Background(), "", true); checks != nil {
		t.Fatalf("проверка прошла без туннеля: %v", checks)
	}
	var seen []string
	r.ObserveYouTube(func(host string) { seen = append(seen, host) })
	waitMeta(t, func() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.tunnel != nil })
	const media = "rr1---sn-probe.googlevideo.com"
	if checks := r.MeasureYouTube(t.Context(), media, true); len(checks) != 3 {
		t.Fatalf("missing WARP probes: %v", checks)
	}
	tn.mu.Lock()
	dials := append([]string(nil), tn.dials...)
	tn.dials = nil
	tn.mu.Unlock()
	if !slices.Contains(dials, media+":443") || slices.Contains(dials, "redirector.googlevideo.com:443") {
		t.Fatalf("WARP probed a different video server: %v", dials)
	}
	r.SetYouTube(true)
	waitMeta(t, func() bool { s, _ := pac.Snapshot(); return strings.HasPrefix(s.AutoConfigURL, r.prefix) })
	script := r.PAC()
	if !strings.Contains(script, `"googlevideo.com"`) || !strings.Contains(script, `"youtube.com"`) || strings.Contains(script, "instagram") {
		t.Fatalf("сценарий: %s", script)
	}
	if !metaTunneled("rr1---sn-abc.googlevideo.com") {
		t.Fatal("узел видео не помечен как идущий через туннель")
	}
	for _, addr := range []string{"rr1---sn-abc.googlevideo.com:443", "i.ytimg.com:443"} {
		conn, err := r.Dial(context.Background(), "tcp", addr)
		if err != nil {
			t.Fatalf("%s не пошёл через туннель: %v", addr, err)
		}
		_ = conn.Close()
	}
	if strings.Join(seen, ",") != "rr1---sn-abc.googlevideo.com,i.ytimg.com" {
		t.Fatalf("автоподбор не узнал узлы, открытые через туннель: %v", seen)
	}
	if _, err := r.Dial(context.Background(), "tcp", "evilyoutube.com:443"); !errors.Is(err, errMetaDirect) {
		t.Fatalf("посторонний домен ушёл в туннель: %v", err)
	}
	r.SetYouTube(false)
	waitMeta(t, func() bool { s, _ := pac.Snapshot(); return s.AutoConfigURL == "" })
	if _, err := r.Dial(context.Background(), "tcp", "www.youtube.com:443"); !errors.Is(err, errMetaDirect) {
		t.Fatalf("YouTube остался в туннеле после возврата: %v", err)
	}
	if len(tn.dials) != 2 {
		t.Fatalf("через туннель прошло: %v", tn.dials)
	}
}

func TestYouTubeWARPHealthRequiresBrowserPAC(t *testing.T) {
	pac := &fakePAC{cur: internetSettings{AutoConfigURL: "http://corp/proxy.pac"}}
	reserve, _ := newTestMeta(t, pac, &fakeMetaTunnel{})
	reserve.allowYouTube([]string{"youtube.com", "googlevideo.com", "ytimg.com"})
	reserve.ensure()
	waitMeta(t, func() bool { reserve.mu.Lock(); defer reserve.mu.Unlock(); return reserve.tunnel != nil })

	a, _ := recoveryFixture(t)
	var published youtubeHealth
	a.publish = func(s youtubeHealth) { published = s }
	a.route = reserve.SetYouTube
	a.routeName = "warp"
	a.tunnelActive = reserve.YouTubePACActive
	a.tunnelMeasure = func(context.Context, string, bool) []youtubeCheck { return goodYouTubeChecks(true) }
	a.measure = func(context.Context, string, bool) []youtubeCheck {
		checks := goodYouTubeChecks(true)
		checks[2] = youtubeCheck{Target: "media_transport", Stage: "tls"}
		return checks
	}
	a.round(t.Context())
	a.lastScan = time.Now()
	a.round(t.Context())
	waitMeta(t, func() bool { reserve.mu.Lock(); defer reserve.mu.Unlock(); return reserve.blocked })
	if !a.fallback || published.Route != "direct" || published.Phase != "unavailable" ||
		published.Checks[2].OK || !published.HealthyAt.IsZero() {
		t.Fatalf("working tunnel masked direct failure while foreign PAC was installed: %+v", published)
	}

	if err := pac.SetAutoConfigURL(""); err != nil || !reserve.publish() {
		t.Fatal("could not publish WARP PAC after clearing the foreign PAC")
	}
	a.round(t.Context())
	if published.Route != "warp" || published.Phase != "healthy" || !youtubeHealthy(published.Checks) {
		t.Fatalf("installed browser PAC did not enable WARP health: %+v", published)
	}
	if err := pac.SetAutoConfigURL("http://corp/proxy.pac"); err != nil {
		t.Fatal(err)
	}
	a.round(t.Context())
	if published.Route != "direct" || published.Phase != "unavailable" || !published.HealthyAt.IsZero() {
		t.Fatalf("replaced PAC left stale WARP health: %+v", published)
	}
}

func TestYouTubeMuxLearnsTunneledMedia(t *testing.T) {
	p := &youtubeMux{media: "rr1---sn-old.googlevideo.com", wake: make(chan struct{}, 1)}
	cancelled := false
	p.cancelRound = func() { cancelled = true }
	p.NoteTunneledMedia("i.ytimg.com")
	if host, _ := p.mediaHost(); host != "rr1---sn-old.googlevideo.com" || cancelled {
		t.Fatalf("превью сменило узел видео: %s", host)
	}
	p.NoteTunneledMedia("RR3---sn-new.googlevideo.com")
	if host, _ := p.mediaHost(); host != "rr3---sn-new.googlevideo.com" || !cancelled {
		t.Fatalf("прямая проверка осталась на старом узле: %s", host)
	}
	select {
	case <-p.wake:
	default:
		t.Fatal("автоподбор не разбужен новым узлом")
	}
}

func (f *fakeMetaTunnel) isClosed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

func metaTunnelIs(r *metaReserve, tn metaDialer) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.tunnel == tn
}

func routeMetaGroup(r *metaReserve, now time.Time, tn metaDialer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.until["instagram.com"] = now.Add(time.Hour)
	r.tunnel = tn
}

// Умерший туннель заменяется проверкой, а не после срывов в браузере.
func TestMetaReserveCheckReplacesDeadTunnel(t *testing.T) {
	fresh := &fakeMetaTunnel{}
	r, now := newTestMeta(t, &fakePAC{}, fresh)
	dead := &fakeMetaTunnel{dead: true}
	routeMetaGroup(r, *now, dead)
	r.check()
	waitMeta(t, func() bool { return metaTunnelIs(r, fresh) })
	if !dead.isClosed() {
		t.Fatal("умерший туннель не закрыт")
	}
}

func TestMetaReserveCheckKeepsLiveTunnel(t *testing.T) {
	r, now := newTestMeta(t, &fakePAC{}, &fakeMetaTunnel{})
	probe := r.probeHealth
	r.probeHealth = func(ctx context.Context, tn tunnel.TunnelDialer) error {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) < 6*time.Second {
			return context.DeadlineExceeded
		}
		return probe(ctx, tn)
	}
	live := &fakeMetaTunnel{}
	routeMetaGroup(r, *now, live)
	r.check()
	if !metaTunnelIs(r, live) || live.isClosed() {
		t.Fatal("живой туннель заменён")
	}
}

func TestYouTubeCDNFailuresKeepSharedWARP(t *testing.T) {
	const addr = "rr1---test.googlevideo.com:443"
	fresh := &fakeMetaTunnel{}
	r, _ := newTestMeta(t, &fakePAC{}, fresh)
	r.allowYouTube([]string{"googlevideo.com"})
	live := &selectiveMetaTunnel{fakeMetaTunnel: &fakeMetaTunnel{}, blocked: addr}
	r.mu.Lock()
	r.tunnel = live
	r.mu.Unlock()
	r.SetYouTube(true)
	waitMeta(t, r.YouTubePACActive)

	conn, err := r.Dial(t.Context(), "tcp", "rr2---test.googlevideo.com:443")
	if err != nil {
		t.Fatalf("working YouTube CDN did not use WARP: %v", err)
	}
	defer conn.Close()
	for range metaBrokenDials {
		if _, err := r.Dial(t.Context(), "tcp", addr); !errors.Is(err, errMetaDirect) {
			t.Fatalf("expected direct fallback for the unavailable CDN: %v", err)
		}
	}
	r.check()
	if live.dials != metaBrokenDials || !metaTunnelIs(r, live) || live.isClosed() {
		t.Fatal("unavailable YouTube CDN replaced the working WARP tunnel")
	}

	live.mu.Lock()
	live.dead = true
	live.mu.Unlock()
	r.check()
	waitMeta(t, func() bool { return metaTunnelIs(r, fresh) })
	if !live.isClosed() {
		t.Fatal("unhealthy WARP tunnel was not closed")
	}
}

func TestDiscordFailuresDoNotInterruptYouTube(t *testing.T) {
	const addr = "gateway.discord.gg:443"
	r, _ := newTestMeta(t, &fakePAC{}, &fakeMetaTunnel{})
	r.allowYouTube([]string{"googlevideo.com"})
	r.allowDiscord([]string{"discord.gg"})
	live := &selectiveMetaTunnel{fakeMetaTunnel: &fakeMetaTunnel{}, blocked: addr}
	r.mu.Lock()
	r.tunnel, r.discordOn = live, true
	r.mu.Unlock()
	r.SetYouTube(true)
	waitMeta(t, r.YouTubePACActive)
	dial := r.dialDiscord(r.direct)
	for range metaBrokenDials {
		if _, err := dial(t.Context(), "tcp", addr); !errors.Is(err, errMetaDirect) {
			t.Fatalf("Discord fallback: %v", err)
		}
	}
	r.check()
	if live.dials != metaBrokenDials || !metaTunnelIs(r, live) || live.isClosed() {
		t.Fatal("Discord failures interrupted a healthy YouTube tunnel")
	}
}

type stalledYouTubeTunnel struct{ *fakeMetaTunnel }

func (tn *stalledYouTubeTunnel) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if addr != "media.googlevideo.com:443" {
		return tn.fakeMetaTunnel.DialContext(ctx, network, addr)
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestYouTubeReserveLeavesTimeForDirect(t *testing.T) {
	r, _ := newTestMeta(t, &fakePAC{}, &fakeMetaTunnel{})
	r.allowYouTube([]string{"googlevideo.com"})
	r.mu.Lock()
	r.tunnel = &stalledYouTubeTunnel{&fakeMetaTunnel{}}
	r.direct = func(ctx context.Context, _, _ string) (net.Conn, error) {
		if err := ctx.Err(); err != nil {
			t.Errorf("direct fallback out of time: %v", err)
		}
		return nil, errMetaDirect
	}
	r.mu.Unlock()
	r.SetYouTube(true)
	waitMeta(t, r.YouTubePACActive)
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	if _, err := r.Dial(ctx, "tcp", "media.googlevideo.com:443"); !errors.Is(err, errMetaDirect) {
		t.Fatalf("direct fallback: %v", err)
	}
}

// Без доменов в резерве туннель не проверяется и не поднимается.
func TestMetaReserveCheckIdleWithoutDomains(t *testing.T) {
	r, _ := newTestMeta(t, &fakePAC{}, &fakeMetaTunnel{})
	dead := &fakeMetaTunnel{dead: true}
	r.mu.Lock()
	r.tunnel = dead
	r.mu.Unlock()
	r.check()
	if !metaTunnelIs(r, dead) {
		t.Fatal("туннель тронут без доменов в резерве")
	}
}

// После срывов соединений туннель поднимается заново сразу, без минутной паузы.
func TestMetaReserveReopensRightAfterBrokenDials(t *testing.T) {
	fresh := &fakeMetaTunnel{}
	r, now := newTestMeta(t, &fakePAC{}, fresh)
	dead := &fakeMetaTunnel{dead: true}
	routeMetaGroup(r, *now, dead)
	for range metaBrokenDials {
		_, _ = r.Dial(context.Background(), "tcp", "instagram.com:443")
	}
	waitMeta(t, func() bool { return metaTunnelIs(r, fresh) })
}

// Пауза после неудачного подъёма растёт от короткой до предельной.
func TestMetaReserveRetryBackoff(t *testing.T) {
	r, now := newTestMeta(t, &fakePAC{}, nil)
	r.open = func(context.Context) (metaDialer, error) { return nil, errors.New("не поднялся") }
	var waits []time.Duration
	for range 6 {
		r.ensure()
		waitMeta(t, func() bool {
			r.mu.Lock()
			defer r.mu.Unlock()
			return !r.opening && r.retryAt.After(*now)
		})
		r.mu.Lock()
		waits = append(waits, r.retryAt.Sub(*now))
		*now = r.retryAt
		r.mu.Unlock()
	}
	want := []time.Duration{15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 3 * time.Minute, 3 * time.Minute}
	for i := range want {
		if waits[i] != want[i] {
			t.Fatalf("паузы %v", waits)
		}
	}
}

func TestMetaReserveRestoresPACRemovedByVPNClient(t *testing.T) {
	pac := &fakePAC{}
	r, _ := newTestMeta(t, pac, &fakeMetaTunnel{})
	r.foreignRetry = 10 * time.Millisecond
	for i := 0; i < metaStallLimit; i++ {
		r.Stall("instagram.com")
	}
	waitMeta(t, func() bool { s, _ := pac.Snapshot(); return strings.HasPrefix(s.AutoConfigURL, r.prefix) })

	// Happ включился: сценарий затёрт его прокси. Чужой прокси не трогаем.
	pac.mu.Lock()
	pac.cur = internetSettings{ProxyEnable: 1, ProxyServer: "127.0.0.1:10809"}
	pac.mu.Unlock()
	r.guardPAC()
	waitMeta(t, func() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.blocked })
	if s, _ := pac.Snapshot(); s.AutoConfigURL != "" {
		t.Fatalf("сценарий поставлен поверх чужого прокси: %q", s.AutoConfigURL)
	}

	// Happ выключился и сценарий не вернул: резерв ставит его сам.
	pac.mu.Lock()
	pac.cur = internetSettings{}
	pac.mu.Unlock()
	waitMeta(t, func() bool { s, _ := pac.Snapshot(); return strings.HasPrefix(s.AutoConfigURL, r.prefix) })

	// Сценарий просто стёрли, чужого прокси нет: ставится сразу.
	_ = pac.SetAutoConfigURL("")
	waitMeta(t, func() bool { r.mu.Lock(); defer r.mu.Unlock(); return !r.blocked })
	r.guardPAC()
	if s, _ := pac.Snapshot(); !strings.HasPrefix(s.AutoConfigURL, r.prefix) {
		t.Fatalf("стёртый сценарий не возвращён: %q", s.AutoConfigURL)
	}
	r.Close()
	r.guardPAC()
	if s, _ := pac.Snapshot(); s.AutoConfigURL != "" {
		t.Fatalf("после выхода сценарий вернулся: %q", s.AutoConfigURL)
	}
}
