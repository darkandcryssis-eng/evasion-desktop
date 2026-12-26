package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fitting-1c/evasion/internal/config"
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/intercept"
	"github.com/fitting-1c/evasion/internal/proxy"
	"github.com/fitting-1c/evasion/internal/strategy"
	"github.com/fitting-1c/evasion/internal/tunnel"
	"github.com/fitting-1c/evasion/internal/vantage"
	"github.com/fitting-1c/evasion/internal/youtubetune"
)

type youtubeCheck struct {
	Target  string      `json:"target"`
	Stage   string      `json:"stage"`
	OK      bool        `json:"ok"`
	Code    int         `json:"code"`
	MS      int64       `json:"ms"`
	DNS     string      `json:"dns,omitempty"`
	Outcome string      `json:"outcome,omitempty"`
	Reason  core.Reason `json:"reason,omitempty"`
	bytes   int64
}
type youtubeHealth struct {
	CheckedAt time.Time `json:"checkedAt"`
	// HealthyAt — когда все три проверки прошли в последний раз. По нему сторож
	// не считает YouTube сломанным, пока состояние лишь мигает между проверками.
	HealthyAt     time.Time      `json:"healthyAt,omitempty"`
	PID           int            `json:"pid"`
	At            time.Time      `json:"at"`
	Phase         string         `json:"phase"`
	Profile       string         `json:"profile"`
	Route         string         `json:"route,omitempty"`
	Switches      int            `json:"switches"`
	Rollbacks     int            `json:"rollbacks"`
	Failures      int            `json:"failures"`
	MediaObserved bool           `json:"mediaObserved"`
	Checks        []youtubeCheck `json:"checks"`
}
type youtubeLease struct {
	port   uint16
	host   string
	remote uint16
}

const youtubeTunnelLease = "tunnel"

type youtubeVerifyProfileKey struct{}

const (
	youtubeRetryDelay = 200 * time.Millisecond
	// youtubeRetryTimeout — бюджет повторной проверки после неудачи: TCP, TLS и
	// ответ всех трёх адресов. 1,5 с не хватало медленным видеосерверам: повтор
	// обрывался по собственному тайм-ауту, автоподбор считал YouTube сломанным,
	// перебирал профили и переключал живой трафик, хотя видео шло. 4 с — столько
	// же, сколько даётся самому TLS-рукопожатию.
	youtubeRetryTimeout     = 4 * time.Second
	youtubeActivityInterval = 5 * time.Second
	youtubeActiveInterval   = 10 * time.Second
	youtubeStatusMaxAge     = 3 * youtubeActiveInterval
	// youtubeFallbackRescan — как часто перебираются профили прямого пути,
	// пока YouTube идёт через WARP.
	youtubeFallbackRescan = 10 * time.Minute
	youtubeWarmMaxAge     = 7 * 24 * time.Hour
	// Профиль ненадёжен, если живые соединения YouTube под ним замирают после
	// рукопожатия: ответ сервера начался и встал. Это подтверждённый срыв, а не
	// повтор ClientHello — тот бывает и без блокировки (потери, смена сети,
	// выход из сна), и по нему профиль больше не меняется.
	youtubeFlakyMinHellos = 24
	youtubeFlakyMinStalls = 3
	youtubeFlakyPercent   = 10
	// Одно окно с повторами — ещё не приговор: браузер повторяет рукопожатия и
	// без блокировки (смена сети, выход из сна, потери на линии). Профиль
	// признаётся ненадёжным, только если повторы держатся столько окон подряд.
	youtubeFlakyWindows = 2
	// Окно, набравшее рукопожатия быстрее этого срока, — разовое массовое
	// переподключение браузера, а не обычный просмотр; по нему не судим.
	youtubeFlakyMinSpan = 10 * time.Second
	// При переборе профиль принимается, только если выдержал столько проверок
	// подряд: одна удачная проверка у профиля «через раз» — частая случайность.
	youtubeScanPasses = 3
	// Ненадёжный профиль не предлагается снова столько времени.
	youtubeFlakyCooldown = 30 * time.Minute
	// youtubeScanWorkers — сколько профилей проверяется одновременно при
	// восстановлении. Пробы разведены по локальным портам (leases), поэтому
	// параллельность не смешивает профили; 3 вместо 2 сокращает худший перебор
	// 12 профилей на треть, не создавая шторма соединений к YouTube.
	youtubeScanWorkers = 3
	// youtubePageBytes — сколько данных страницы должно дойти при глубокой
	// проверке; заведомо больше порога, после которого ТСПУ замораживает поток.
	youtubePageBytes = 64 << 10
)

// youtubeFlakyQuiet — до какого времени (unix) повторы рукопожатий браузера не
// считаются признаком плохого профиля: после смены настроек прокси Windows
// браузер переоткрывает все соединения разом.
var youtubeFlakyQuiet atomic.Int64

const youtubeFlakyQuietFor = 45 * time.Second

// youtubeProbeTLS — подмена настроек TLS проверки в тестах.
var youtubeProbeTLS func(*tls.Config)

type youtubeMux struct {
	dial       func(context.Context, string, string) (net.Conn, error)
	watchProbe probeWatcher
	mu         sync.Mutex
	base       proxy.StrategyProvider
	scope      *config.DomainSet
	active     string
	// image — отдельный профиль для узлов превью (ytimg.com); пусто — как у
	// остального YouTube. Нужен там, где сайт и видео идут, а картинки нет.
	image       string
	choices     map[string]proxy.Selection
	leases      map[youtubeLease]string
	media       string
	lastUse     time.Time
	mediaAt     time.Time
	lastWake    time.Time
	wake        chan struct{}
	cancelRound context.CancelFunc
	mediaStalls youtubeMediaStalls
	// liveHellos/liveRetx — живые ClientHello браузера к YouTube и их повторы
	// при текущем профиле. Повтор — рукопожатие не прошло с первого раза, и
	// видео ждёт секунду и больше: так виден профиль, который «работает через раз».
	liveHellos, liveRetx int
	// liveStalls — сколько из них замерло после рукопожатия под обходом.
	liveStalls int
	// liveSince — когда пришло первое рукопожатие текущего окна;
	// flakyStreak — сколько окон подряд набрали долю повторов выше порога.
	liveSince   time.Time
	flakyStreak int
	// deadMedia — узлы видео, которые не открываются напрямую, когда другие
	// узлы идут на том же профиле. Проверки их обходят: виноват адрес узла,
	// а не способ обхода, и новые способы из-за него не выводятся.
	deadMedia map[string]*youtubeDeadNode
}

// youtubeDeadNode — узел видео на паузе: до какого времени и когда плеер
// последний раз в него стучался.
type youtubeDeadNode struct{ until, seen time.Time }

const (
	// youtubeDeadNodePause — сколько узел видео не проверяется после того,
	// как признан сломанным.
	youtubeDeadNodePause = 10 * time.Minute
	// youtubeDeadNodeInUse — плеер ещё сидит на сломанном узле, если стучался
	// в него не раньше этого: тогда YouTube остаётся в WARP.
	youtubeDeadNodeInUse = time.Minute
	youtubeDeadNodeLimit = 32
)

func newYouTubeMux(base proxy.StrategyProvider, scope *config.DomainSet) (*youtubeMux, error) {
	p := &youtubeMux{base: base, scope: scope, active: "current", choices: map[string]proxy.Selection{}, leases: map[youtubeLease]string{}, wake: make(chan struct{}, 1)}
	for _, name := range append(append([]string{}, youtubetune.Profiles...), youtubetune.ImageProfiles...) {
		if name == "current" {
			continue
		}
		s, e := youtubetune.Profile(name, nil)
		if e != nil {
			return nil, e
		}
		static, e := proxy.NewStaticProvider(s)
		if e != nil {
			return nil, e
		}
		p.choices[name] = static.Select(proxy.ConnMeta{})
	}
	return p, nil
}
func (p *youtubeMux) Select(m proxy.ConnMeta) proxy.Selection {
	if !m.IsClientHello || !youtubetune.IsYouTube(m.SNI) || !p.scope.Matches(m.Host, m.SNI) {
		return p.base.Select(m)
	}
	var cancelRound context.CancelFunc
	p.mu.Lock()
	name := p.active
	lease, leased := p.leases[youtubeLease{m.LocalPort, m.Host, m.Port}]
	if leased && lease == youtubeTunnelLease {
		p.mu.Unlock()
		return proxy.Selection{}
	}
	if leased {
		name = lease
	} else {
		now := time.Now()
		p.lastUse = now
		if p.liveHellos == 0 {
			p.liveSince = now
		}
		p.liveHellos++
		if validMediaHost(m.SNI) {
			p.mediaStalls.register(m, now)
			cancelRound = p.noteMediaLocked(m.SNI, now)
		}
	}
	if name == "active" {
		name = p.active
	}
	// Проба с именем профиля проверяет именно его; живой трафик и проверка
	// «как сейчас» берут для превью их отдельный профиль.
	if (!leased || lease == "active") && p.image != "" && youtubetune.IsImageHost(m.SNI) {
		name = p.image
	}
	p.mu.Unlock()
	if cancelRound != nil {
		cancelRound()
	}
	if name == "media-sld" {
		if validMediaHost(m.SNI) {
			name = "split-sld"
		} else {
			name = "fake-sld"
		}
	}
	if name == "current" {
		return p.base.Select(m)
	}
	if m.PayloadLength > 0 && m.PayloadLength < strategy.MinOverlapPayload {
		if name == "overlap" {
			name = "split-forward"
		}
		if name == "fake-overlap" {
			name = "fake-split"
		}
	}
	p.mu.Lock()
	sel, ok := p.choices[name]
	p.mu.Unlock()
	if !ok {
		return p.base.Select(m)
	}
	return sel
}

// addChoice регистрирует выведенный профиль под именем name.
func (p *youtubeMux) addChoice(name string, s *strategy.Strategy) error {
	static, err := proxy.NewStaticProvider(s)
	if err != nil {
		return err
	}
	p.mu.Lock()
	p.choices[name] = static.Select(proxy.ConnMeta{})
	p.mu.Unlock()
	return nil
}

// removeChoice снимает выведенный профиль; действующий не снимается.
func (p *youtubeMux) removeChoice(name string) {
	if !youtubeEvolvedPattern.MatchString(name) {
		return
	}
	p.mu.Lock()
	if p.active != name && p.image != name {
		delete(p.choices, name)
	}
	p.mu.Unlock()
}

func (p *youtubeMux) strategyOf(name string) *strategy.Strategy {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.choices[name].Strategy
}

// known — профиль name можно поставить действующим.
func (p *youtubeMux) known(name string) bool {
	if name == "current" || name == "media-sld" {
		return true
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.choices[name]
	return ok
}

func (p *youtubeMux) ReportFailure(sni string, failed core.StrategyID) {
	if youtubetune.IsYouTube(sni) {
		p.noteRetransmit()
	}
	if reporter, ok := p.base.(intercept.FailureReporter); ok {
		reporter.ReportFailure(sni, failed)
	}
}

func (p *youtubeMux) set(name string) {
	p.mu.Lock()
	if p.active != name {
		p.liveHellos, p.liveRetx, p.liveStalls, p.flakyStreak = 0, 0, 0, 0
		p.mediaStalls.reset()
	}
	p.active = name
	p.mu.Unlock()
}

// noteRetransmit — браузер повторил ClientHello к YouTube или соединение
// сорвалось после рукопожатия.
func (p *youtubeMux) noteRetransmit() { p.mu.Lock(); p.liveRetx++; p.mu.Unlock() }

// NoteStall — живое соединение YouTube замерло после рукопожатия под обходом
// (сообщает перехват). Проверки автоподбора идут по своим портам и сюда не
// попадают.
func (p *youtubeMux) NoteStall(sni string, desynced bool) {
	if !desynced || !youtubetune.IsYouTube(sni) {
		return
	}
	p.mu.Lock()
	p.liveStalls++
	p.mu.Unlock()
}

// flaky — у текущего профиля заметная доля живых соединений замирает после
// рукопожатия несколько окон подряд. Счётчики окна обнуляются, чтобы следующая
// оценка шла по свежему трафику; возвращаются данные последнего окна.
func (p *youtubeMux) flaky() (hellos, stalls int, bad bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if time.Now().Unix() < youtubeFlakyQuiet.Load() {
		p.liveHellos, p.liveRetx, p.liveStalls, p.flakyStreak = 0, 0, 0, 0
		return 0, 0, false
	}
	hellos, stalls = p.liveHellos, p.liveStalls
	if hellos < youtubeFlakyMinHellos {
		return hellos, stalls, false
	}
	burst := !p.liveSince.IsZero() && time.Since(p.liveSince) < youtubeFlakyMinSpan
	p.liveHellos, p.liveRetx, p.liveStalls = 0, 0, 0
	switch {
	case burst:
		return hellos, stalls, false
	case stalls < youtubeFlakyMinStalls || stalls*100 < hellos*youtubeFlakyPercent:
		p.flakyStreak = 0
		return hellos, stalls, false
	}
	p.flakyStreak++
	if p.flakyStreak < youtubeFlakyWindows {
		return hellos, stalls, false
	}
	p.flakyStreak = 0
	return hellos, stalls, true
}

// noteMediaLocked запоминает узел видео, на который пошёл плеер, и будит
// автоподбор. Возвращает отмену текущего круга, если узел сменился.
func (p *youtubeMux) noteMediaLocked(sni string, now time.Time) context.CancelFunc {
	var cancelRound context.CancelFunc
	host := strings.ToLower(sni)
	if dead := p.deadMedia[host]; dead != nil {
		if now.Before(dead.until) {
			dead.seen = now
			return nil
		}
		delete(p.deadMedia, host)
	}
	changed := host != p.media
	if changed {
		p.media = host
		cancelRound = p.cancelRound
	}
	if changed || now.Sub(p.lastWake) >= youtubeActivityInterval {
		p.lastWake = now
		select {
		case p.wake <- struct{}{}:
		default:
		}
	}
	p.mediaAt = now
	return cancelRound
}

// NoteTunneledMedia — плеер открыл узел видео в обход перехвата (через
// туннель резерва): прямые проверки должны идти к тому же узлу.
func (p *youtubeMux) NoteTunneledMedia(host string) {
	if !validMediaHost(host) {
		return
	}
	now := time.Now()
	p.mu.Lock()
	p.lastUse = now
	cancelRound := p.noteMediaLocked(host, now)
	p.mu.Unlock()
	if cancelRound != nil {
		cancelRound()
	}
}

// markDeadMedia ставит узел видео на паузу и снимает его с проверок:
// следующие проверки идут к другому узлу, который откроет плеер.
func (p *youtubeMux) markDeadMedia(host string, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.deadMedia == nil {
		p.deadMedia = map[string]*youtubeDeadNode{}
	}
	for h, d := range p.deadMedia {
		if !now.Before(d.until) || len(p.deadMedia) >= youtubeDeadNodeLimit {
			delete(p.deadMedia, h)
		}
	}
	p.deadMedia[host] = &youtubeDeadNode{until: now.Add(youtubeDeadNodePause), seen: now}
	if p.media == host {
		p.media = ""
		p.mediaAt = time.Time{}
	}
}

// deadMediaInUse — плеер всё ещё стучится в узел, признанный сломанным.
func (p *youtubeMux) deadMediaInUse(now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, d := range p.deadMedia {
		if now.Before(d.until) && now.Sub(d.seen) < youtubeDeadNodeInUse {
			return true
		}
	}
	return false
}

func (p *youtubeMux) setImage(name string) { p.mu.Lock(); p.image = name; p.mu.Unlock() }
func (p *youtubeMux) imageProfile() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.image
}
func (p *youtubeMux) current() string { p.mu.Lock(); defer p.mu.Unlock(); return p.active }
func (p *youtubeMux) mediaHost() (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.media != "" {
		return p.media, true
	}
	return "redirector.googlevideo.com", false
}
func validMediaHost(host string) bool {
	host = strings.ToLower(host)
	if len(host) > 253 || host == "redirector.googlevideo.com" || !strings.HasSuffix(host, ".googlevideo.com") {
		return false
	}
	for _, r := range host {
		if r != '.' && r != '-' && (r < 'a' || r > 'z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

type youtubeConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *youtubeConn) Close() error { c.once.Do(c.release); return c.Conn.Close() }
func (p *youtubeMux) lease(c net.Conn, name string) net.Conn {
	if p.leases == nil {
		return c
	}
	l := c.LocalAddr().(*net.TCPAddr)
	r := c.RemoteAddr().(*net.TCPAddr)
	k := youtubeLease{uint16(l.Port), r.IP.String(), uint16(r.Port)}
	p.mu.Lock()
	p.leases[k] = name
	p.mu.Unlock()
	return &youtubeConn{Conn: c, release: func() { p.mu.Lock(); delete(p.leases, k); p.mu.Unlock() }}
}

// Each probe registers its connected socket before net/http sends ClientHello.
// Candidate selection is limited to that exact endpoint; user flows keep active.
func (p *youtubeMux) probe(parent context.Context, name, target, url string, short bool) (r youtubeCheck) {
	r = youtubeCheck{Target: target, Stage: "tcp"}
	probe := liveProbe{stage: "tcp", watch: p.watchProbe}
	if name == youtubeTunnelLease {
		probe.watch = nil
	}
	start := time.Now()
	var probeErr error
	defer func() {
		_, applied := probe.finish()
		if r.Outcome != "" {
			return
		}
		outcome, reason := liveProbeOutcome(parent, r.Stage, probeErr, probe.watch == nil || applied != "", r.OK)
		r.Outcome, r.Reason = outcome.String(), reason
		r.OK = outcome == core.OutcomeOK
		r.MS = time.Since(start).Milliseconds()
	}()
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if short {
		tc.CurvePreferences = []tls.CurveID{tls.X25519}
	}
	if youtubeProbeTLS != nil {
		youtubeProbeTLS(tc)
	}
	tr := &http.Transport{Proxy: nil, ForceAttemptHTTP2: true, TLSClientConfig: tc, DisableKeepAlives: true, TLSHandshakeTimeout: 4 * time.Second, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		dial := p.dial
		if dial == nil {
			dial = (&net.Dialer{Timeout: 3 * time.Second}).DialContext
		}
		c, e := dial(ctx, network, youtubePinned(ctx, address))
		if e != nil {
			return nil, e
		}
		probe.connected(c)
		return p.lease(c, name), nil
	}}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(probe.trace(ctx), "GET", url, nil)
	if e != nil {
		r.Outcome, r.Reason = core.OutcomeInconclusive.String(), core.ReasonLocalError
		return r
	}
	req.Header.Set("User-Agent", "Evasion-Connection-Check/2")
	req.Header.Set("Cache-Control", "no-cache")
	if target == "site" || target == "image" {
		req.Header.Set("Accept-Encoding", "identity")
	}
	response, e := (&http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if e != nil {
		probeErr = e
		probe.mu.Lock()
		r.Stage = probe.stage
		probe.mu.Unlock()
		if dns, ok := errors.AsType[*net.DNSError](e); ok {
			r.Stage = "dns"
			switch {
			case dns.IsTimeout:
				r.DNS = "timeout"
			case dns.IsNotFound:
				r.DNS = "not_found"
			default:
				r.DNS = "error"
			}
		} else if r.Stage == "dns" && errors.Is(e, context.DeadlineExceeded) {
			r.DNS = "timeout"
		}
		return r
	}
	defer response.Body.Close()
	r.Code = response.StatusCode
	r.Stage = "http"
	switch target {
	case "site":
		if r.Code == http.StatusOK {
			r.Stage = "transfer"
			n, err := io.Copy(io.Discard, io.LimitReader(response.Body, youtubePageBytes))
			r.bytes = n
			probeErr = err
			r.OK = n >= youtubePageBytes
		}
	case "image":
		if r.Code == http.StatusOK {
			r.Stage = "transfer"
			minBytes := int64(youtubePageBytes)
			if url == youtubeImageFallbackURL {
				minBytes = youtubeImageFallbackMinBytes
			}
			var magic [2]byte
			if _, err := io.ReadFull(response.Body, magic[:]); err == nil && magic == [2]byte{0xff, 0xd8} {
				n, err := io.Copy(io.Discard, io.LimitReader(response.Body, minBytes-int64(len(magic))))
				r.bytes = n + int64(len(magic))
				probeErr = err
				r.OK = n+int64(len(magic)) >= minBytes
			} else {
				probeErr = err
			}
		}
	case "media_transport":
		r.OK = r.Code == http.StatusNoContent || r.Code == http.StatusNotFound
	}
	return r
}

func (p *youtubeMux) probeImage(ctx context.Context, name string, short bool) youtubeCheck {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	check := p.probe(ctx, name, "image", youtubeImageURL, short)
	if check.Code == http.StatusNotFound && ctx.Err() == nil {
		fallback := p.probe(ctx, name, "image", youtubeImageFallbackURL, short)
		fallback.MS += check.MS
		return fallback
	}
	return check
}

func (p *youtubeMux) measure(ctx context.Context, name string, short bool) []youtubeCheck {
	media, _ := p.mediaHost()
	image := name
	if ctx.Value(youtubeVerifyProfileKey{}) == true && p.imageProfile() != "" {
		image = "active"
	}
	ch := make(chan youtubeCheck, 3)
	go func() { ch <- p.probe(ctx, name, "site", "https://www.youtube.com/", short) }()
	go func() { ch <- p.probeImage(ctx, image, short) }()
	go func() { ch <- p.probe(ctx, name, "media_transport", "https://"+media+"/generate_204", short) }()
	checks := make([]youtubeCheck, 0, cap(ch))
	for range cap(ch) {
		checks = append(checks, <-ch)
	}
	return checks
}
func youtubeHealthy(checks []youtubeCheck) bool {
	if len(checks) != 3 {
		return false
	}
	seen := map[string]bool{}
	for _, v := range checks {
		if !v.OK || seen[v.Target] {
			return false
		}
		seen[v.Target] = true
	}
	return seen["site"] && seen["image"] && seen["media_transport"]
}

// youtubeOnlyMediaFailed — сайт и превью открылись, не открылся только узел
// видео, и не из-за DNS.
func youtubeOnlyMediaFailed(checks []youtubeCheck) bool {
	media := false
	for _, check := range checks {
		switch {
		case check.Target == "media_transport":
			if check.OK || check.Stage == "dns" {
				return false
			}
			media = true
		case !check.OK:
			return false
		}
	}
	return media
}

func youtubeOnlyDNSFailures(checks []youtubeCheck) bool {
	failed := false
	for _, check := range checks {
		if check.OK {
			continue
		}
		if check.Stage != "dns" || check.DNS == "" {
			return false
		}
		failed = true
	}
	return failed
}

func youtubeOnlyConnectFailures(checks []youtubeCheck) bool {
	failed := false
	for _, check := range checks {
		if check.OK || check.Reason == core.ReasonResolveFailed {
			continue
		}
		if check.Reason != core.ReasonConnectFailed {
			return false
		}
		failed = true
	}
	return failed
}

func youtubeOutcome(checks []youtubeCheck) core.Outcome {
	if youtubeHealthy(checks) {
		return core.OutcomeOK
	}
	for _, check := range checks {
		if !check.OK && check.Outcome != core.OutcomeInconclusive.String() && check.Stage != "dns" {
			return core.OutcomeFail
		}
	}
	return core.OutcomeInconclusive
}

type youtubeRecovery struct {
	// imagePin закрепляет узел превью за рабочим адресом, когда превью не
	// идут ни на одном профиле; nil — не используется.
	imagePin        *youtubeImagePin
	paused          func() bool
	route           func(bool)
	fallback        bool
	directGood      int
	nextShort       bool
	consecutive     int
	dnsFailures     int
	failureByShape  [2]int
	checkedShape    [2]bool
	p               *youtubeMux
	state           youtubeHealth
	measure         func(context.Context, string, bool) []youtubeCheck
	tunnelMeasure   func(context.Context, string, bool) []youtubeCheck
	gatewayMeasure  func(context.Context, string, bool) []youtubeCheck
	onGateway       bool
	tunnelChecks    []youtubeCheck
	tunnelCheckedAt time.Time
	tunnelActive    func() bool
	altMedia        func(context.Context, bool) youtubeCheck
	routeName       string
	control         func(context.Context) bool
	allowlist       func() bool
	identity        func() string
	publish         func(youtubeHealth)
	store           func(id, profile, media string)
	load            func(string) string
	network         string
	warm            string
	media           string
	lastScan        time.Time
	// log получает по строке на каждую смену состояния: по ним видно, что
	// автоподбор делал в момент, когда видео встало.
	log        *slog.Logger
	lastLogged string
	// onDNSBlocked вызывается, когда YouTube не открывается только из-за DNS
	// (провайдер не отдаёт адреса). true — подмена DNS включена, стоит
	// перепроверить сразу.
	onDNSBlocked func() bool
	resetDNS     func()
	// flakyUntil — профили, признанные ненадёжными по живому трафику.
	flakyUntil      map[string]time.Time
	mediaStallUntil map[string]time.Time
	// evo выводит новые профили, когда готовые не прошли; evoKey — отпечаток
	// сети, к которому привязаны выведенные профили. nil — выведение выключено.
	evo    *youtubeEvolver
	evoKey func() string
	// scores — счёт профилей в последнем переборе: по нему выбираются
	// родители и видна причина срывов.
	scoresMu sync.Mutex
	scores   map[string]youtubeEvolveScore
}

func (a *youtubeRecovery) noteScore(name string, checks []youtubeCheck) {
	a.scoresMu.Lock()
	if a.scores == nil {
		a.scores = map[string]youtubeEvolveScore{}
	}
	a.scores[name] = scoreYouTubeEvolve(checks)
	a.scoresMu.Unlock()
}

func (a *youtubeRecovery) takeScores() map[string]youtubeEvolveScore {
	a.scoresMu.Lock()
	defer a.scoresMu.Unlock()
	out := a.scores
	a.scores = nil
	return out
}

// Verify both handshake shapes concurrently, retaining full probe timeouts.
func (a *youtubeRecovery) verify(ctx context.Context, name string) ([]youtubeCheck, core.Outcome) {
	ctx = context.WithValue(ctx, youtubeVerifyProfileKey{}, true)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		short  bool
		checks []youtubeCheck
	}
	results := make(chan result, 2)
	for _, short := range []bool{false, true} {
		go func(short bool) { results <- result{short, a.measure(ctx, name, short)} }(short)
	}
	var checks []youtubeCheck
	outcome := core.OutcomeOK
	for range 2 {
		r := <-results
		switch youtubeOutcome(r.checks) {
		case core.OutcomeFail:
			outcome = core.OutcomeFail
			cancel()
		case core.OutcomeInconclusive:
			if outcome == core.OutcomeOK {
				outcome = core.OutcomeInconclusive
			}
		}
		if !r.short {
			checks = r.checks
		}
	}
	return checks, outcome
}

func (a *youtubeRecovery) candidates(ctx context.Context, old string) <-chan string {
	// Первым идёт профиль, который уже доказал себя в этой сети: восстановление
	// занимает одну проверку вместо перебора, и лишних переключений не бывает.
	order := []string{"split-sld", "split", "split-forward", "fake-sld", "media-sld", "multisplit", "fake-multisplit", "fake-disorder", "fake-forward", "fake-split", "overlap", "fake-overlap", "current"}
	// Следом — профили, выведенные для этой сети, от быстрого к медленному.
	a.takeScores()
	first := []string{}
	if warm := a.load(a.identity()); warm != "" && warm != old && a.p.known(warm) {
		first = append(first, warm)
	}
	if a.evo != nil {
		first = append(first, a.evo.names...)
	}
	if len(first) > 0 {
		next := make([]string, 0, len(order)+len(first))
		seen := map[string]bool{}
		for _, name := range append(first, order...) {
			if !seen[name] {
				seen[name] = true
				next = append(next, name)
			}
		}
		order = next
	}
	jobs := make(chan string, len(order))
	for _, name := range order {
		if name != old {
			jobs <- name
		}
	}
	close(jobs)
	results := make(chan string)
	var wg sync.WaitGroup
	for range youtubeScanWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for name := range jobs {
				if ctx.Err() != nil || a.allowlist != nil && a.allowlist() {
					return
				}
				checks, outcome := a.verify(ctx, name)
				if ctx.Err() == nil {
					a.noteScore(name, checks)
				}
				if outcome == core.OutcomeOK {
					select {
					case results <- name:
					case <-ctx.Done():
						return
					}
				}
			}
		}()
	}
	go func() { wg.Wait(); close(results) }()
	return results
}

// youtubeOnlyImageFailed — сайт и видеосеть прошли, не прошли только превью.
func youtubeOnlyImageFailed(checks []youtubeCheck) bool {
	if len(checks) != 3 {
		return false
	}
	failed := false
	for _, check := range checks {
		if check.Target == "image" {
			failed = !check.OK
		} else if !check.OK {
			return false
		}
	}
	return failed
}

// scanImage ищет профиль, на котором превью проходят youtubeScanPasses раз
// подряд при обеих формах рукопожатия. Пробы идут по своим портам (leases) и
// живой трафик не трогают. Пустая строка — такого профиля нет.
func (a *youtubeRecovery) scanImage(ctx context.Context) string {
	skip := a.p.imageProfile()
	if skip == "" {
		skip = a.p.current()
	}
	order := append([]string{"split-sld", "split", "split-forward", "fake-sld", "multisplit", "fake-multisplit", "fake-disorder", "fake-forward", "fake-split", "overlap", "fake-overlap"}, youtubetune.ImageProfiles...)
	for _, name := range order {
		if a.allowlist != nil && a.allowlist() {
			return ""
		}
		if name == skip {
			continue
		}
		passed := true
		for pass := 0; pass < youtubeScanPasses && passed; pass++ {
			for _, short := range []bool{false, true} {
				if ctx.Err() != nil {
					return ""
				}
				passed = passed && youtubeImageOK(a.measure(ctx, name, short))
			}
		}
		if passed {
			return name
		}
	}
	return ""
}

func youtubeImageOK(checks []youtubeCheck) bool {
	for _, check := range checks {
		if check.Target == "image" {
			return check.OK
		}
	}
	return false
}

func (a *youtubeRecovery) resetNetwork(id string, clearMedia bool) {
	if a.imagePin != nil && a.network != "" && a.network != id {
		a.imagePin.forget()
	}
	a.network = id
	if a.evo != nil && a.evoKey != nil {
		a.evo.restore(a.evoKey(), a.p)
	}
	a.warm = a.load(id)
	if !a.p.known(a.warm) {
		a.warm = ""
	}
	a.setFallback(false)
	a.flakyUntil, a.mediaStallUntil = nil, nil
	a.nextShort = false
	a.dnsFailures = 0
	a.state.HealthyAt = time.Time{}
	if clearMedia && a.resetDNS != nil {
		a.resetDNS()
	}
	a.p.mu.Lock()
	defer a.p.mu.Unlock()
	a.p.image = ""
	a.p.liveHellos, a.p.liveRetx, a.p.flakyStreak = 0, 0, 0
	a.p.liveSince = time.Time{}
	a.p.active = a.warm
	if a.p.active == "" {
		a.p.active = "current"
	}
	if clearMedia {
		a.p.mediaStalls.reset()
		a.mediaStallUntil = nil
		a.p.media = ""
		a.p.mediaAt = time.Time{}
		a.p.lastUse = time.Time{}
		a.p.lastWake = time.Time{}
		a.p.deadMedia = nil
	}
}

func (a *youtubeRecovery) setFallback(enabled bool) {
	if a.route == nil || a.fallback == enabled {
		return
	}
	a.fallback = enabled
	a.directGood = 0
	a.tunnelChecks = nil
	a.tunnelCheckedAt = time.Time{}
	if !enabled {
		a.onGateway = false
	}
	a.route(enabled)
}

func (a *youtubeRecovery) setGatewayMeasure(gateway tunnel.TunnelDialer) {
	if gateway != nil {
		a.gatewayMeasure = func(ctx context.Context, media string, short bool) []youtubeCheck {
			return measureYouTubeReserve(ctx, gateway.DialContext, media, short)
		}
	}
}

func (a *youtubeRecovery) checkFallback(ctx context.Context, media string, short bool) []youtubeCheck {
	if a.onGateway {
		return a.checkGateway(ctx, media, short)
	}
	probeCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	return a.tunnelMeasure(probeCtx, media, short)
}

func (a *youtubeRecovery) checkGateway(ctx context.Context, media string, short bool) []youtubeCheck {
	probeCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	return a.gatewayMeasure(probeCtx, media, short)
}

func (a *youtubeRecovery) enableFallback(ctx context.Context, id, media string, checkedShort, allowGateway bool) {
	switching := a.fallback
	if a.route == nil || switching && (a.onGateway || !allowGateway || a.gatewayMeasure == nil ||
		a.tunnelCheckedAt.IsZero() || youtubeHealthy(a.tunnelChecks)) {
		return
	}
	short := checkedShort
	if !switching {
		short = !checkedShort
	}
	var checks []youtubeCheck
	if allowGateway && a.gatewayMeasure != nil {
		checks = a.checkGateway(ctx, media, short)
		proven := youtubeHealthy(checks) && ctx.Err() == nil && youtubeHealthy(a.checkGateway(ctx, media, !short))
		latest, _ := a.p.mediaHost()
		if ctx.Err() != nil || a.identity() != id || latest != media || a.allowlist != nil && a.allowlist() {
			return
		}
		if proven {
			a.onGateway = true
		}
	}
	if !a.onGateway && a.tunnelMeasure != nil {
		if switching {
			return
		}
		checks = a.checkFallback(ctx, media, short)
		latest, _ := a.p.mediaHost()
		if ctx.Err() != nil || a.identity() != id || latest != media || !youtubeHealthy(checks) {
			return
		}
	}
	if switching {
		a.directGood = 0
		a.route(true)
	} else {
		a.setFallback(true)
	}
	a.tunnelChecks = checks
	a.tunnelCheckedAt = time.Now().UTC()
}

func youtubeGatewayEligible(checks []youtubeCheck, mediaStalled, addressBlocked bool) bool {
	if mediaStalled || addressBlocked {
		return true
	}
	for _, check := range checks {
		if !check.OK && check.Stage == "transfer" && check.bytes >= 12<<10 && check.bytes <= 20<<10 {
			return true
		}
	}
	return false
}

func (a *youtubeRecovery) round(ctx context.Context) time.Duration {
	id := a.identity()
	networkChanged := id != a.network
	if networkChanged {
		a.resetNetwork(id, true)
	}
	ctx, cancelRound := context.WithCancel(ctx)
	a.p.mu.Lock()
	a.p.cancelRound = cancelRound
	a.p.mu.Unlock()
	defer func() {
		a.p.mu.Lock()
		a.p.cancelRound = nil
		a.p.mu.Unlock()
		cancelRound()
	}()
	media, observed := a.p.mediaHost()
	if networkChanged || media != a.media {
		a.media = media
		a.consecutive = 0
		a.directGood = 0
		a.failureByShape = [2]int{}
		a.checkedShape = [2]bool{}
		a.state.Failures = 0
		a.state.Checks = nil
		a.state.CheckedAt = time.Time{}
		a.lastScan = time.Time{}
		a.tunnelChecks = nil
		a.tunnelCheckedAt = time.Time{}
	}
	a.state.MediaObserved = observed
	previousProfile := a.state.Profile
	a.state.Profile = a.p.current()
	if a.allowlist != nil && a.allowlist() {
		a.state.Phase = "mobile_allowlist"
		a.state.Checks = nil
		a.state.CheckedAt = time.Time{}
		a.consecutive, a.dnsFailures, a.state.Failures = 0, 0, 0
		a.failureByShape, a.checkedShape = [2]int{}, [2]bool{}
		a.lastScan = time.Time{}
		a.emit()
		return youtubeRetryDelay
	}
	if a.paused != nil && a.paused() {
		a.state.Phase = "network_down"
		a.state.Checks = nil
		a.emit()
		return 10 * time.Second
	}
	// Фоновый замер не должен затирать свежий результат или причину сбоя.
	keepStatus := previousProfile == a.state.Profile && a.keepDirectStatus(time.Now())
	a.state.Phase = "checking"
	if !keepStatus {
		a.emit()
	}
	shape := 0
	if a.nextShort {
		shape = 1
	}
	probeCtx := ctx
	cancel := func() {}
	if a.state.Failures > 0 {
		probeCtx, cancel = context.WithTimeoutCause(ctx, youtubeRetryTimeout, errLiveProbeBudget)
	}
	short := a.nextShort
	var tunnelResult chan []youtubeCheck
	if a.fallback && a.tunnelMeasure != nil {
		tunnelResult = make(chan []youtubeCheck, 1)
		go func() { tunnelResult <- a.checkFallback(ctx, media, short) }()
	}
	checks := a.measure(probeCtx, "active", short)
	cancel()
	var tunnelChecks []youtubeCheck
	if tunnelResult != nil {
		tunnelChecks = <-tunnelResult
	}
	if ctx.Err() != nil || a.identity() != id {
		return 0
	}
	if latest, _ := a.p.mediaHost(); latest != media {
		return 0
	}
	if a.allowlist != nil && a.allowlist() {
		return 0
	}
	if tunnelResult != nil {
		a.tunnelChecks = tunnelChecks
		a.tunnelCheckedAt = time.Now().UTC()
		if a.onGateway && !youtubeHealthy(tunnelChecks) {
			a.setFallback(false)
		}
	}
	a.nextShort = !a.nextShort
	a.state.Checks = checks
	a.state.CheckedAt = time.Now().UTC()
	if youtubeOutcome(checks) == core.OutcomeInconclusive {
		a.state.Phase = "inconclusive"
		dnsFailed := youtubeOnlyDNSFailures(checks)
		addressFailed := youtubeOnlyConnectFailures(checks)
		if dnsFailed || addressFailed {
			a.dnsFailures++
			if dnsFailed {
				a.state.Phase = "dns_error"
			}
			if a.dnsFailures < 2 {
				a.emit()
				return youtubeRetryDelay
			}
		} else {
			a.dnsFailures = 0
		}
		if a.control != nil && !a.control(ctx) {
			a.state.Phase = "network_down"
		} else {
			a.enableFallback(ctx, id, media, short, addressFailed && a.control != nil)
			if ctx.Err() != nil || a.identity() != id || a.allowlist != nil && a.allowlist() {
				return 0
			}
			if (dnsFailed || addressFailed) && a.onDNSBlocked != nil && a.onDNSBlocked() {
				a.emit()
				return 3 * time.Second
			}
		}
		a.emit()
		return 30 * time.Second
	}
	a.dnsFailures = 0
	a.checkedShape[shape] = true
	hellos, stalls, flaky := a.p.flaky()
	name := a.state.Profile
	now := time.Now()
	if host, streams := a.p.takeMediaStalls(now); streams >= youtubeMediaMinStalls {
		if a.mediaStallUntil == nil {
			a.mediaStallUntil = map[string]time.Time{}
		}
		a.mediaStallUntil[name] = now.Add(youtubeFlakyCooldown)
		if a.log != nil {
			a.log.Warn("YouTube: потоки видео зависают около 16 КиБ, ищем другой профиль",
				"профиль", name, "узел_видео", host, "потоков", streams)
		}
		a.lastScan = time.Time{}
	}
	mediaStalled := now.Before(a.mediaStallUntil[name])
	if flaky {
		if a.flakyUntil == nil {
			a.flakyUntil = map[string]time.Time{}
		}
		a.flakyUntil[name] = time.Now().Add(youtubeFlakyCooldown)
		if a.log != nil {
			a.log.Warn("YouTube: профиль работает через раз — соединения замирают после рукопожатия, ищем надёжнее",
				"профиль", name, "рукопожатий", hellos, "замерло", stalls)
		}
		a.lastScan = time.Time{}
	}
	if flaky || mediaStalled {
		a.failureByShape[shape] = max(a.failureByShape[shape], 1)
		a.consecutive = max(a.consecutive, 1)
	}
	if youtubeHealthy(checks) && !flaky && !mediaStalled {
		a.state.HealthyAt = time.Now().UTC()
		a.consecutive = 0
		a.failureByShape[shape] = 0
		a.state.Failures = max(a.failureByShape[0], a.failureByShape[1])
		if a.state.Failures > 0 {
			a.directGood = 0
			a.state.Phase = "degraded"
			a.emit()
			return youtubeRetryDelay
		}
		if !a.checkedShape[0] || !a.checkedShape[1] {
			a.emit()
			return youtubeRetryDelay
		}
		if a.fallback {
			// Пока плеер сидит на сломанном узле, прямой путь ему не поможет.
			if a.p.deadMediaInUse(time.Now()) {
				a.directGood = 0
			} else {
				a.directGood++
			}
			if a.directGood >= 3 {
				a.setFallback(false)
			}
		}
		a.state.Phase = "healthy"
		if observed {
			a.store(id, a.p.current(), media)
		} else {
			a.state.Phase = "awaiting_media"
		}
		a.emit()
		a.p.mu.Lock()
		recent := time.Since(a.p.lastUse) < 5*time.Minute
		a.p.mu.Unlock()
		if recent {
			return youtubeActiveInterval
		}
		return 3 * time.Minute
	}
	a.consecutive++
	a.directGood = 0
	a.failureByShape[shape]++
	a.state.Failures = max(a.consecutive, max(a.failureByShape[0], a.failureByShape[1]))
	a.state.Phase = "degraded"
	a.emit()
	if a.state.Failures < 2 {
		return youtubeRetryDelay
	}
	online := a.control == nil || a.control(ctx)
	if ctx.Err() != nil || a.identity() != id {
		return 0
	}
	if !online {
		a.state.Phase = "network_down"
		a.emit()
		return 30 * time.Second
	}
	a.enableFallback(ctx, id, media, short, youtubeGatewayEligible(checks, mediaStalled, false))
	if ctx.Err() != nil || a.identity() != id {
		return 0
	}
	if observed && a.altMedia != nil && youtubeOnlyMediaFailed(checks) {
		altCtx, cancelAlt := context.WithTimeout(ctx, youtubeRetryTimeout)
		alt := a.altMedia(altCtx, a.nextShort)
		cancelAlt()
		if ctx.Err() != nil || a.identity() != id {
			return 0
		}
		if alt.OK {
			a.p.markDeadMedia(media, time.Now())
			if a.log != nil {
				a.log.Warn("YouTube: узел видео не открывается напрямую, а другие узлы идут — виноват узел, а не способ обхода; узел на паузе, новые способы не выводятся",
					"узел", media, "пауза_мин", int(youtubeDeadNodePause.Minutes()), "запасной_путь", a.fallback)
			}
			a.state.Phase = "degraded"
			a.emit()
			return youtubeRetryDelay
		}
	}
	rescan, wait := 2*time.Minute, 30*time.Second
	if a.fallback {
		// YouTube уже идёт через WARP: прямой путь проверяется реже, а профили
		// по нему перебираются раз в 10 минут. Частые проверки только
		// нагружают узел видео, который прямой путь всё равно не пропускает.
		rescan, wait = youtubeFallbackRescan, time.Minute
	}
	if !a.lastScan.IsZero() && time.Since(a.lastScan) < rescan {
		a.state.Phase = "unavailable"
		a.emit()
		return wait
	}
	a.lastScan = time.Now()
	if !mediaStalled && youtubeOnlyImageFailed(checks) {
		// Сайт и видео идут, не грузятся только превью: общий профиль не
		// трогаем, а узлам превью подбираем свой.
		a.state.Phase = "recovering"
		a.emit()
		// Сначала адреса: если провайдер гасит сам адрес узла превью, профиль
		// не поможет, а проверка адресов короче перебора профилей.
		pinned := a.imagePin != nil && a.imagePin.pin(ctx)
		if ctx.Err() != nil || a.identity() != id {
			return 0
		}
		if !pinned {
			name := a.scanImage(ctx)
			if ctx.Err() != nil || a.identity() != id {
				return 0
			}
			if name == "" {
				if a.log != nil {
					a.log.Warn("YouTube: превью (i.ytimg.com) не открываются ни с одного адреса и ни на одном профиле, остальной YouTube работает")
				}
				a.state.Phase = "unavailable"
				a.emit()
				return 30 * time.Second
			}
			a.p.setImage(name)
			if a.log != nil {
				a.log.Info("YouTube: для превью подобран отдельный профиль", "профиль", name)
			}
		}
		a.consecutive = 0
		a.failureByShape = [2]int{}
		a.state.Failures = 0
		a.state.Switches++
		a.state.Phase = "recovered"
		a.emit()
		return youtubeRetryDelay
	}
	old := a.p.current()
	a.state.Phase = "recovering"
	a.emit()
	scanCtx, stopScan := context.WithCancel(ctx)
	candidates := a.candidates(scanCtx, old)
	defer func() {
		stopScan()
		for range candidates {
		}
	}()
	for name := range candidates {
		if ctx.Err() != nil || a.allowlist != nil && a.allowlist() {
			return 0
		}
		if latest, _ := a.p.mediaHost(); latest != media {
			return 0
		}
		if now := time.Now(); now.Before(a.flakyUntil[name]) || now.Before(a.mediaStallUntil[name]) {
			continue
		}
		ok, abort, inconclusive := a.adopt(ctx, name, id, media, observed)
		if abort {
			return 0
		}
		if inconclusive {
			a.lastScan = time.Time{}
			a.state.Phase = "inconclusive"
			a.emit()
			return youtubeRetryDelay
		}
		if ok {
			return youtubeActiveInterval
		}
	}
	// Ни один профиль не помог. Частая причина — провайдер подменяет ответы
	// обычного DNS: проверка (системный DNS) идёт на поддельные адреса и
	// обрывается на TCP или TLS, хотя браузер с защищённым DNS видео смотрит.
	// Подмена ответов — не отказ DNS, поэтому ветка dns_error её не ловит.
	// Включаем ответы через DoH для имён YouTube и сразу перепроверяем профили.
	if a.onDNSBlocked != nil && a.onDNSBlocked() {
		if a.log != nil {
			a.log.Info("YouTube: ни один профиль не прошёл — адреса YouTube теперь берутся через защищённый DNS, перепроверка")
		}
		a.lastScan = time.Time{}
		a.state.Phase = "recovering"
		a.emit()
		return 3 * time.Second
	}
	// Готовые профили кончились: выводим новые из лучших по счёту.
	if adopted, abort := a.evolve(ctx, id, media, observed); abort {
		return 0
	} else if adopted {
		return youtubeActiveInterval
	}
	// Надёжного профиля нет. Остаётся прежний: он хотя бы работал на живом
	// трафике, а профиль, случайно прошедший одну-две проверки, бывает хуже
	// (так YouTube уходил с «через раз» на почти нерабочий). С прежнего
	// профиля снимается и пометка ненадёжного — лучше его всё равно нет.
	delete(a.flakyUntil, old)
	a.state.Phase = "unavailable"
	a.emit()
	return 30 * time.Second
}

// adopt подтверждает профиль на выделенных соединениях и только потом
// переключает живой трафик. abort — круг надо прервать
// (отмена, смена сети, узла видео или режим белых списков); inconclusive —
// проверка не дала ответа, и профиль не засчитывается ни в плюс, ни в минус.
func (a *youtubeRecovery) adopt(ctx context.Context, name, id, media string, observed bool) (ok, abort, inconclusive bool) {
	var verified []youtubeCheck
	outcome := core.OutcomeInconclusive
	passes := 0
	for passes < youtubeScanPasses {
		var checks []youtubeCheck
		checks, outcome = a.verify(ctx, name)
		if ctx.Err() != nil || outcome != core.OutcomeOK {
			break
		}
		verified = checks
		passes++
	}
	if ctx.Err() != nil || a.allowlist != nil && a.allowlist() {
		return false, true, false
	}
	if passes < youtubeScanPasses {
		if outcome == core.OutcomeInconclusive {
			return false, false, true
		}
		a.state.Rollbacks++
		return false, false, false
	}
	latest, _ := a.p.mediaHost()
	if a.identity() != id || latest != media {
		return false, true, false
	}
	a.p.set(name)
	a.state.Profile = name
	a.state.Checks = verified
	a.state.CheckedAt = time.Now().UTC()
	a.state.HealthyAt = a.state.CheckedAt
	a.state.Switches++
	a.consecutive = 0
	a.failureByShape = [2]int{}
	a.checkedShape = [2]bool{true, true}
	a.state.Failures = 0
	a.directGood = 0
	if a.fallback && a.tunnelMeasure != nil && !a.tunnelCheckedAt.IsZero() && !youtubeHealthy(a.tunnelChecks) &&
		!a.p.deadMediaInUse(a.state.CheckedAt) {
		a.setFallback(false)
	}
	a.state.Phase = "recovered"
	if observed {
		a.store(id, name, media)
	} else {
		a.state.Phase = "awaiting_media"
	}
	a.emit()
	return true, false, false
}

func (a *youtubeRecovery) keepDirectStatus(now time.Time) bool {
	s := a.state
	if a.fallback || (s.Route != "" && s.Route != "direct") || !recentYouTubeCheck(s.CheckedAt, now) || len(s.Checks) == 0 {
		return false
	}
	switch s.Phase {
	case "healthy", "recovered", "awaiting_media":
		return s.Failures == 0 && a.checkedShape == [2]bool{true, true} && youtubeHealthy(s.Checks)
	case "degraded", "dns_error", "inconclusive", "unavailable", "network_down":
		return true
	}
	return false
}

func recentYouTubeCheck(checked, now time.Time) bool {
	return !checked.After(now) && now.Sub(checked) < youtubeStatusMaxAge
}

func (a *youtubeRecovery) emit() {
	usingFallback := a.fallback && (a.tunnelActive == nil || a.tunnelActive())
	if a.route != nil {
		a.state.Route = "direct"
		if usingFallback {
			a.state.Route = "vpn"
			if a.routeName != "" {
				a.state.Route = a.routeName
			}
		}
	}
	a.state.PID = enginePID()
	a.state.At = time.Now().UTC()
	state := a.state
	if usingFallback && a.tunnelMeasure != nil && state.Phase == "checking" && !recentYouTubeCheck(a.tunnelCheckedAt, state.At) {
		state.Checks = nil
		state.CheckedAt = time.Time{}
	} else if usingFallback && a.tunnelMeasure != nil && !a.tunnelCheckedAt.IsZero() && state.Phase != "stopped" && state.Phase != "network_down" && state.Phase != "mobile_allowlist" {
		state.Checks = a.tunnelChecks
		state.CheckedAt = a.tunnelCheckedAt
		if youtubeHealthy(state.Checks) {
			state.HealthyAt = state.CheckedAt
			state.Failures = 0
			state.Phase = "healthy"
			if !state.MediaObserved {
				state.Phase = "awaiting_media"
			}
		} else if state.Phase == "healthy" || state.Phase == "awaiting_media" || state.Phase == "checking" {
			state.Phase = "degraded"
		}
	}
	a.publish(state)
	a.logState(state)
}

func measureYouTubeReserve(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), media string, short bool) []youtubeCheck {
	p := &youtubeMux{dial: dial, media: media}
	return p.measure(ctx, "", short)
}

func (a *youtubeRecovery) logState(state youtubeHealth) {
	if a.log == nil || state.Phase == "checking" {
		return
	}
	failed := make([]string, 0, len(state.Checks))
	for _, check := range state.Checks {
		if !check.OK {
			failed = append(failed, fmt.Sprintf("%s:%s:%d", check.Target, check.Stage, check.Code))
		}
	}
	sort.Strings(failed)
	line := fmt.Sprintf("%s|%s|%s|%s", state.Phase, state.Profile, state.Route, strings.Join(failed, ","))
	if line == a.lastLogged {
		return
	}
	a.lastLogged = line
	a.log.Info("YouTube: состояние автоподбора", "состояние", state.Phase, "профиль", state.Profile,
		"маршрут", state.Route, "срывов", state.Failures, "не_прошли", strings.Join(failed, ","), "узел_видео", a.media)
}
func (a *youtubeRecovery) run(ctx context.Context) {
	if a.imagePin != nil {
		a.imagePin.restore()
		defer a.imagePin.clear()
	}
	defer func() { a.setFallback(false); a.state.Phase = "stopped"; a.emit() }()
	for {
		d := a.round(ctx)
		if ctx.Err() != nil {
			return
		}
		if d == 0 {
			select {
			case <-a.p.wake:
			default:
			}
			continue
		}
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		case <-a.p.wake:
			t.Stop()
		}
	}
}

type youtubeInterfaces []vantage.Iface

func (s youtubeInterfaces) Interfaces() ([]vantage.Iface, error) { return s, nil }

func youtubeRouteInterfaces(ip net.IP, list []vantage.Iface) []vantage.Iface {
	var routed []vantage.Iface
	for _, iface := range list {
		for _, address := range iface.Addrs {
			if address.IP.Equal(ip) {
				routed = append(routed, iface)
				break
			}
		}
	}
	return routed
}

func youtubeNetworkFingerprint() string {
	list, err := vantage.SystemInterfaces().Interfaces()
	if err != nil {
		return ""
	}
	conn, err := net.Dial("udp4", "192.0.2.1:443")
	if err == nil {
		if address, ok := conn.LocalAddr().(*net.UDPAddr); ok {
			if routed := youtubeRouteInterfaces(address.IP, list); len(routed) > 0 {
				list = routed
			}
		}
		_ = conn.Close()
	}
	fingerprint, err := vantage.Fingerprint(youtubeInterfaces(list))
	if err != nil {
		return ""
	}
	return fingerprint
}

func youtubeIdentityForFingerprint(cfg *config.Config, fingerprint string) string {
	if fingerprint == "" {
		return ""
	}
	s := cfg.Strategies["video"]
	if s == nil {
		s = cfg.Strategy
	}
	b, _ := strategy.Marshal(s)
	sum := sha256.Sum256(append([]byte(fingerprint+"|youtube-auto-v2|"), b...))
	return hex.EncodeToString(sum[:])
}

func youtubeIdentity(cfg *config.Config) string {
	return youtubeIdentityForFingerprint(cfg, youtubeNetworkFingerprint())
}
func writeYouTubeJSON(path string, v any) {
	b, e := json.Marshal(v)
	if e != nil {
		return
	}
	if os.MkdirAll(filepath.Dir(path), 0700) != nil {
		return
	}
	tmp := path + ".tmp"
	if os.WriteFile(tmp, b, 0600) == nil {
		if os.Rename(tmp, path) != nil {
			os.Remove(tmp)
		}
	}
}

type youtubeWarmProfile struct {
	Identity string    `json:"identity"`
	Profile  string    `json:"profile"`
	At       time.Time `json:"at"`
	Media    string    `json:"media,omitempty"`
}

func youtubeProfileAllowed(s string) bool {
	if s == "media-sld" || youtubeEvolvedPattern.MatchString(s) {
		return true
	}
	for _, v := range youtubetune.Profiles {
		if s == v {
			return true
		}
	}
	return false
}

func loadYouTubeWarm(path, id string, now time.Time) (youtubeWarmProfile, bool) {
	var v youtubeWarmProfile
	b, e := os.ReadFile(path)
	if e != nil || len(b) >= 4096 || json.Unmarshal(b, &v) != nil || id == "" || v.Identity != id || !youtubeProfileAllowed(v.Profile) || now.Sub(v.At) >= youtubeWarmMaxAge || v.At.After(now.Add(time.Minute)) {
		return youtubeWarmProfile{}, false
	}
	if !validMediaHost(v.Media) {
		v.Media = ""
	}
	return v, true
}

func loadYouTubeWarmProfile(path, id string, now time.Time) string {
	v, ok := loadYouTubeWarm(path, id, now)
	if !ok {
		return ""
	}
	return v.Profile
}

func newYouTubeRecovery(p *youtubeMux, cfg *config.Config, dir string) *youtubeRecovery {
	cache := filepath.Join(dir, "youtube-known-good.json")
	a := &youtubeRecovery{p: p, measure: p.measure, identity: func() string { return youtubeIdentity(cfg) }, publish: func(s youtubeHealth) { writeYouTubeJSON(filepath.Join(dir, "youtube-health.json"), s) }, store: func(id, name, media string) {
		if id != "" {
			writeYouTubeJSON(cache, youtubeWarmProfile{Identity: id, Profile: name, At: time.Now().UTC(), Media: media})
		}
	}, load: func(id string) string {
		return loadYouTubeWarmProfile(cache, id, time.Now())
	}}
	if len(cfg.ControlTargets) > 0 {
		a.control = controlTargetsHealthy(cfg.ControlTargets)
	}
	a.altMedia = func(ctx context.Context, short bool) youtubeCheck {
		return p.probe(ctx, "active", "media_transport", "https://redirector.googlevideo.com/generate_204", short)
	}
	if a.evo = newYouTubeEvolver(dir); a.evo != nil {
		a.evoKey = youtubeNetworkFingerprint
	}
	a.resetNetwork(a.identity(), false)
	if warm, ok := loadYouTubeWarm(cache, a.network, time.Now()); ok && warm.Profile == a.warm && warm.Media != "" {
		p.mu.Lock()
		if p.media == "" {
			p.media = warm.Media
			p.mediaAt = time.Now()
		}
		p.mu.Unlock()
	}
	return a
}

func (a *youtubeRecovery) startProfile(name string) bool {
	if a.warm != "" || name == "" || !youtubeProfileAllowed(name) {
		return false
	}
	a.p.set(name)
	return true
}

func prepareYouTubeAuto(cfg *config.Config, domains *config.DomainSet, groups []string) (*config.DomainSet, bool) {
	if cfg.Observe || !domains.Matches("www.youtube.com", "www.youtube.com") || youtubetune.ValidateVideoGroup(cfg) != nil {
		return domains, false
	}
	seen := map[string]bool{}
	for _, host := range cfg.Groups["video"] {
		seen[host] = true
	}
	for _, host := range youtubetune.Domains {
		if !seen[host] {
			cfg.Groups["video"] = append(cfg.Groups["video"], host)
		}
	}
	mode := config.QUICBlock
	if cfg.QUICMode == config.QUICFake {
		mode = config.QUICFake
	}
	cfg.YouTubeQUICMode = &mode
	if next, e := cfg.DomainSet(groups); e == nil {
		return next, true
	}
	return domains, false
}
