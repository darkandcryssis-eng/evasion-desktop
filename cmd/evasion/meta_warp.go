package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fitting-1c/evasion/dnsshield"
	"github.com/fitting-1c/evasion/internal/discordproxy"
	"github.com/fitting-1c/evasion/internal/tunnel"
)

// Резерв Instagram и Threads: когда соединения с доменом этой группы под
// обходом раз за разом срываются (стратегия не прошла или соединение замёрзло
// после рукопожатия), вся группа уводится в туннель WARP: страница собирается
// из нескольких её доменов, и по одному их переводить бесполезно.
// Движок вносит домен в сценарий автонастройки прокси Windows, браузер
// приводит его на локальный прокси, прокси ведёт соединение через туннель.
// В сценарии и в туннеле бывают только домены группы; всё остальное идёт
// прежним путём.
const (
	defaultSiteReserveListen = dnsshield.ReserveProxyAddress
	metaStallWindow          = 5 * time.Minute
	metaStallLimit           = 3 // срывов одного домена за окно
	// Срок долгий намеренно: каждая смена сценария прокси заставляет браузер
	// переоткрыть все соединения, и это бьёт по остальным сервисам. Группа
	// уходит в туннель один раз и остаётся в нём, в том числе после перезапуска.
	metaHostTTL = 12 * time.Hour
	// После неудачного подъёма туннеля пауза растёт от 15 с до 3 мин: первый
	// срыв чаще всего случайный, и ждать после него 3 минуты незачем.
	metaTunnelRetry    = 15 * time.Second
	metaTunnelRetryMax = 3 * time.Minute
	// Пока через туннель идут домены, он проверяется сам: умерший туннель
	// заменяется, не дожидаясь, пока в него упрутся соединения браузера.
	metaHealthEvery   = 20 * time.Second
	metaBrokenDials   = 3
	metaWARPStateFile = "warp-meta.json" // своё устройство: общий ключ с голосом или игрой рвал бы оба туннеля
	metaWARPProfile   = "warp-meta-profile"
	metaHostsFile     = "warp-meta-hosts.json"
	discordWARPFile   = "warp-discord.json"
	metaStatusFile    = "meta-reserve.json"
)

var discordWARPDomains = []string{"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discord.co", "discordstatus.com"}

type warpDiscordConn struct {
	net.Conn
}

func isWARPDiscordConn(c net.Conn) bool {
	_, ok := c.(*warpDiscordConn)
	return ok
}

type metaReserveStatus struct {
	State     string    `json:"state"`
	Stalls    int       `json:"stalls"`
	Threshold int       `json:"threshold"`
	WindowSec int       `json:"windowSec"`
	Reason    string    `json:"reason,omitempty"`
	RetryAt   time.Time `json:"retryAt,omitzero"`
}

func writeMetaReserveStatus(dir string, status metaReserveStatus, log *slog.Logger) {
	if log != nil {
		log.Info("резерв Meta: состояние", "state", status.State, "max_stalls_per_domain", status.Stalls,
			"threshold", status.Threshold, "window_sec", status.WindowSec, "reason", status.Reason, "retry_at", status.RetryAt)
	}
	writeYouTubeJSON(filepath.Join(dir, metaStatusFile), struct {
		metaReserveStatus
		PID int `json:"pid"`
	}{status, enginePID()})
}

func startSiteReserve(parent context.Context, listen, dir string, metaDomains, youtubeDomains []string, observe bool, settings pacSettings, logger *slog.Logger) (*metaReserve, func(), error) {
	return startSiteReserveDomains(parent, listen, dir, metaDomains, youtubeDomains, nil, observe, settings, logger)
}

func startSiteReserveDomains(parent context.Context, listen, dir string, metaDomains, youtubeDomains, discordDomains []string, observe bool, settings pacSettings, logger *slog.Logger) (*metaReserve, func(), error) {
	if observe || (len(metaDomains) == 0 && len(youtubeDomains) == 0 && len(discordDomains) == 0) {
		return nil, func() {}, nil
	}
	ln, err := net.Listen("tcp4", listen)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	direct := (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	reserve := newMetaReserve(ctx, dir, metaDomains, dnsshield.Default.Dial(direct), settings, ln.Addr().String(), logger)
	reserve.allowYouTube(youtubeDomains)
	reserve.allowDiscord(discordDomains)
	if tr := startSiteTransparentRedirect(ctx, reserve, settings, logger); tr != nil {
		reserve.setTransparent(tr)
	}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dnsshield.IsReserveTarget(addr) {
			return reserve.dialDNS(ctx, network, addr)
		}
		host, _, err := net.SplitHostPort(addr)
		if err != nil || (reserve.domain(host) == "" && !reserve.youtubeDomain(host) && !reserve.discordDomain(host)) {
			return nil, fmt.Errorf("узел вне резерва сайтов: %q", addr)
		}
		return reserve.Dial(ctx, network, addr)
	}
	server := &discordproxy.Server{Dial: dial, Passthrough: dial, ExtraPassthrough: dnsshield.IsReserveTarget, PAC: reserve.PAC, Logger: logger}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.Serve(ctx, ln)
		reserve.Close()
	}()
	return reserve, func() { cancel(); <-done }, nil
}

func (r *metaReserve) dialDNS(ctx context.Context, network, addr string) (net.Conn, error) {
	r.mu.Lock()
	tn := r.tunnel
	r.mu.Unlock()
	if tn == nil {
		return nil, errors.New("резерв DNS: туннель ещё не поднят")
	}
	dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return tn.DialContext(dctx, network, addr)
}

func clearSiteReservePAC(settings pacSettings) bool {
	return clearStaleSitePAC(settings, defaultSiteReserveListen) ||
		clearStaleSitePAC(settings, defaultDiscordTunnelListen)
}

// metaStallHook — куда перехват сообщает о соединении, сорванном под обходом.
var metaStallHook atomic.Pointer[func(sni string)]

// metaTunneledHook — идёт ли узел сейчас через туннель резерва.
var metaTunneledHook atomic.Pointer[func(host string) bool]

// metaTunneled — узел уже уведён в туннель: срывы его прямых соединений
// (их открывают только собственные проверки движка) ничего не значат.
func metaTunneled(host string) bool {
	hook := metaTunneledHook.Load()
	return hook != nil && (*hook)(host)
}

func reportMetaStall(sni string) {
	if hook := metaStallHook.Load(); hook != nil {
		(*hook)(sni)
	}
}

type metaDialer interface {
	tunnel.TunnelDialer
	Close() error
}

type metaReserve struct {
	ctx            context.Context
	domains        []string          // домены группы, только они могут уйти в туннель
	youtube        []string          // домены YouTube: уходят в туннель только по решению автоподбора
	discord        []string          // домены Discord: уходят в туннель, когда все прямые адреса заморожены
	onYouTube      func(host string) // узел YouTube пошёл через туннель: автоподбор не видит его в перехвате
	onDiscordReady func()            // туннель WARP готов для Discord: можно оборвать зависшие прямые соединения
	direct         func(context.Context, string, string) (net.Conn, error)
	open           func(context.Context) (metaDialer, error)
	probeHealth    func(context.Context, tunnel.TunnelDialer) error
	settings       pacSettings
	listen         string
	prefix         string
	file           string
	discordFile    string
	log            *slog.Logger
	now            func() time.Time
	foreignRetry   time.Duration

	mu               sync.Mutex
	stalls           map[string][]time.Time
	until            map[string]time.Time // домен → до какого времени идёт через туннель
	tunnel           metaDialer
	opening          bool
	retryAt          time.Time
	retryWait        time.Duration
	failureReason    string
	lastStatus       metaReserveStatus
	broken           int
	version          int
	installed        bool
	refused          bool
	blocked          bool // в Windows стоит чужой прокси; сценарий ждёт, пока его уберут
	closed           bool
	youtubeOn        bool
	youtubePublished bool
	discordOn        bool
	discordUntil     time.Time
	gateway          tunnel.TunnelDialer
	youtubeGateway   bool
	transparent      transparentRedirector
}

func (r *metaReserve) setTransparent(tr transparentRedirector) {
	r.mu.Lock()
	r.transparent = tr
	active := r.installed
	hosts := r.pacHostsLocked()
	r.mu.Unlock()
	if tr != nil && active && len(hosts) > 0 {
		tr.SetDomains(hosts)
	}
}

// ObserveHostIP feeds observed (SNI -> dstIP) associations from intercept.Engine
// into the transparent TCP redirector's domain table.
func (r *metaReserve) ObserveHostIP(host string, ip netip.Addr) {
	if r == nil || !ip.IsValid() || host == "" {
		return
	}
	r.mu.Lock()
	tr := r.transparent
	r.mu.Unlock()
	if tr != nil {
		tr.Observe(host, ip, 10*time.Minute)
	}
}

// metaForeignRetry — как часто проверяется, убран ли чужой прокси из Windows.
const metaForeignRetry = 20 * time.Second

func newMetaReserve(ctx context.Context, dir string, domains []string, direct func(context.Context, string, string) (net.Conn, error), settings pacSettings, listen string, logger *slog.Logger) *metaReserve {
	r := &metaReserve{ctx: ctx, direct: direct, settings: settings, listen: listen, prefix: "http://" + listen + "/proxy.pac",
		file: filepath.Join(dir, metaHostsFile), discordFile: filepath.Join(dir, discordWARPFile), log: logger, now: time.Now, stalls: map[string][]time.Time{}, until: map[string]time.Time{}, foreignRetry: metaForeignRetry,
		probeHealth: tunnel.VerifyHTTPS}
	for _, d := range domains {
		if d = strings.ToLower(strings.TrimSuffix(d, ".")); siteHostOK(d) {
			r.domains = append(r.domains, d)
		}
	}
	r.open = func(ctx context.Context) (metaDialer, error) {
		return openUDPWARP(ctx, dir, metaWARPStateFile, metaWARPProfile, logger)
	}
	r.restore()
	hook := r.Stall
	metaStallHook.Store(&hook)
	tunneled := func(host string) bool {
		d := r.domain(host)
		yt := r.youtubeDomain(host)
		dc := r.discordDomain(host)
		if d == "" && !yt && !dc {
			return false
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		if yt {
			return r.youtubeOn
		}
		if dc {
			return r.discordOn && (r.discordUntil.IsZero() || r.now().Before(r.discordUntil))
		}
		return (!r.youtubeGateway || r.tunnel != nil) && r.now().Before(r.until[d])
	}
	metaTunneledHook.Store(&tunneled)
	r.emitStatus()
	go r.watch()
	context.AfterFunc(ctx, func() {
		metaStallHook.CompareAndSwap(&hook, nil)
		metaTunneledHook.CompareAndSwap(&tunneled, nil)
	})
	return r
}

// domain — домен группы, которому принадлежит узел ("" — узел не из группы).
func (r *metaReserve) domain(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, d := range r.domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return d
		}
	}
	return ""
}

// allowYouTube разрешает уводить в туннель домены YouTube. Сами они туда не
// попадают: включает и выключает их только автоподбор YouTube (SetYouTube),
// когда ни один прямой профиль не проходит.
func (r *metaReserve) allowYouTube(domains []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, d := range domains {
		if d = strings.ToLower(strings.TrimSuffix(d, ".")); siteHostOK(d) {
			r.youtube = append(r.youtube, d)
		}
	}
}

func (r *metaReserve) youtubeDomain(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, d := range r.youtube {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// allowDiscord разрешает уводить в туннель домены Discord, когда провайдер
// замораживает все прямые адреса Cloudflare.
func (r *metaReserve) allowDiscord(domains []string) {
	r.mu.Lock()
	for _, d := range domains {
		if d = strings.ToLower(strings.TrimSuffix(d, ".")); siteHostOK(d) {
			r.discord = append(r.discord, d)
		}
	}
	hasDiscord := len(r.discord) > 0
	r.mu.Unlock()
	if hasDiscord {
		r.restoreDiscord()
	}
}

func (r *metaReserve) discordDomain(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, d := range r.discord {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

func (r *metaReserve) ObserveDiscordReady(fn func()) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.onDiscordReady = fn
	ready := r.discordOn && r.tunnel != nil
	r.mu.Unlock()
	if ready && fn != nil {
		fn()
	}
}

func (r *metaReserve) DiscordOn() bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.closed && r.discordOn && (r.discordUntil.IsZero() || r.now().Before(r.discordUntil))
}

func (r *metaReserve) SetDiscord(enabled bool) {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.closed || len(r.discord) == 0 {
		r.mu.Unlock()
		return
	}
	was := r.discordOn
	if enabled {
		r.discordOn = true
		r.discordUntil = r.now().Add(metaHostTTL)
	} else {
		r.discordOn = false
		r.discordUntil = time.Time{}
	}
	readyCb := r.onDiscordReady
	r.mu.Unlock()
	if !enabled {
		if was {
			r.clearDiscordPersist()
			if r.log != nil {
				r.log.Info("резерв Discord: прямые адреса снова отвечают, Discord возвращён на прямой обход")
			}
			go r.publish()
		}
		return
	}
	r.persistDiscord()
	if !was && r.log != nil {
		r.log.Warn("резерв Discord: прямые адреса Discord заморожены, Discord переводится в WARP", "на", metaHostTTL.String())
	}
	go func() {
		if r.engage() {
			if !was && r.log != nil {
				r.log.Info("резерв Discord: Discord идёт через WARP", "доменов", len(r.discord))
			}
			if readyCb != nil {
				readyCb()
			}
		}
	}()
}

func (r *metaReserve) restoreDiscord() {
	if r.discordFile == "" {
		return
	}
	data, err := os.ReadFile(r.discordFile)
	if err != nil || len(data) > 4096 {
		return
	}
	var saved struct {
		Until time.Time `json:"until"`
	}
	if json.Unmarshal(data, &saved) != nil {
		return
	}
	now := r.now()
	if !now.Before(saved.Until) || saved.Until.Sub(now) > metaHostTTL {
		return
	}
	r.mu.Lock()
	if r.closed || len(r.discord) == 0 {
		r.mu.Unlock()
		return
	}
	r.discordOn = true
	r.discordUntil = saved.Until
	r.mu.Unlock()
	if r.log != nil {
		r.log.Info("резерв Discord: Discord из прошлого запуска сразу идёт через WARP")
	}
	go func() {
		if r.engage() {
			r.mu.Lock()
			cb := r.onDiscordReady
			r.mu.Unlock()
			if cb != nil {
				cb()
			}
		}
	}()
}

func (r *metaReserve) persistDiscord() {
	if r.discordFile == "" {
		return
	}
	r.mu.Lock()
	until := r.discordUntil
	r.mu.Unlock()
	data, err := json.Marshal(struct {
		Until time.Time `json:"until"`
	}{Until: until})
	if err == nil {
		_ = os.MkdirAll(filepath.Dir(r.discordFile), 0o755)
		_ = os.WriteFile(r.discordFile, data, 0o600)
	}
}

func (r *metaReserve) clearDiscordPersist() {
	if r.discordFile != "" {
		_ = os.Remove(r.discordFile)
	}
}

// dialDiscord оборачивает прямой dialer прокси Discord: когда активен резерв
// WARP для Discord, соединения идут через туннель WARP.
func (r *metaReserve) dialDiscord(fallback discordproxy.DialContextFunc) discordproxy.DialContextFunc {
	if r == nil {
		return fallback
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		r.mu.Lock()
		on := !r.closed && r.discordOn && (r.discordUntil.IsZero() || r.now().Before(r.discordUntil))
		tn := r.tunnel
		r.mu.Unlock()
		if on {
			if tn == nil {
				r.ensure()
			} else {
				conn, err := r.viaTunnel(ctx, tn, network, addr, false)
				if err == nil {
					return &warpDiscordConn{Conn: conn}, nil
				}
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
			}
		}
		return fallback(ctx, network, addr)
	}
}

// SetYouTube уводит домены YouTube в туннель WARP или возвращает их на прямой
// путь. Подъём туннеля и смена сценария идут в фоне: автоподбор не ждёт.
// ObserveYouTube передаёт автоподбору узлы YouTube, открытые через туннель.
func (r *metaReserve) ObserveYouTube(fn func(host string)) {
	r.mu.Lock()
	r.onYouTube = fn
	r.mu.Unlock()
}

func (r *metaReserve) SetYouTube(enabled bool) {
	r.setYouTube(enabled, false)
}

func (r *metaReserve) setYouTube(enabled, gateway bool) {
	r.mu.Lock()
	gateway = enabled && gateway && r.gateway != nil
	if r.closed || len(r.youtube) == 0 || (r.youtubeOn == enabled && r.youtubeGateway == gateway) {
		r.mu.Unlock()
		return
	}
	r.youtubeOn = enabled
	r.youtubeGateway = gateway
	if !enabled {
		r.youtubePublished = false
	}
	r.mu.Unlock()
	if !enabled {
		go r.publish()
		return
	}
	go func() {
		if r.engage() {
			r.log.Info("резерв YouTube: сценарий прокси включён", "доменов", len(r.youtube))
		}
	}()
}

func (r *metaReserve) YouTubePACActive() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || !r.youtubeOn || !r.youtubePublished || (r.tunnel == nil && !r.youtubeGateway) {
		return false
	}
	if r.transparent != nil && r.transparent.Active() {
		return true
	}
	current, err := r.settings.Snapshot()
	return err == nil && strings.HasPrefix(current.AutoConfigURL, r.prefix) && !foreignSettings(current, r.prefix)
}

// MeasureYouTube проверяет сайт, превью и видеосеть YouTube через туннель.
// Пока туннель не поднят, он поднимается в фоне, а проверка не проходит:
// автоподбор повторит её следующим кругом.
func (r *metaReserve) MeasureYouTube(ctx context.Context, media string, short bool) []youtubeCheck {
	r.ensure()
	r.mu.Lock()
	tn := r.tunnel
	r.mu.Unlock()
	if tn == nil {
		return nil
	}
	return measureYouTubeReserve(ctx, tn.DialContext, media, short)
}

// restore возвращает в туннель домены прошлого запуска, срок которых не истёк:
// сервис открывается сразу, без новой серии зависаний.
func (r *metaReserve) restore() {
	data, err := os.ReadFile(r.file)
	if err != nil || len(data) > 1<<16 {
		return
	}
	var saved map[string]time.Time
	if json.Unmarshal(data, &saved) != nil {
		return
	}
	now := r.now()
	for host, until := range saved {
		if r.domain(host) == host && now.Before(until) && until.Sub(now) <= metaHostTTL {
			r.until[host] = until
		}
	}
	if len(r.until) > 0 {
		r.log.Info("резерв Instagram: домены из прошлого запуска сразу идут через WARP", "домены", r.tunneled())
		go r.engage()
	}
}

func (r *metaReserve) persist() {
	r.mu.Lock()
	data, err := json.Marshal(r.until)
	r.mu.Unlock()
	if err == nil {
		_ = os.MkdirAll(filepath.Dir(r.file), 0o755)
		_ = os.WriteFile(r.file, data, 0o600)
	}
}

// tunneled — домены, которые сейчас ведутся через туннель.
func (r *metaReserve) tunneled() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.tunneledLocked()
}

func (r *metaReserve) tunneledLocked() []string {
	now := r.now()
	var out []string
	for host, until := range r.until {
		if now.Before(until) {
			out = append(out, host)
		} else {
			delete(r.until, host)
		}
	}
	if r.youtubeOn {
		out = append(out, r.youtube...)
	}
	if r.discordOn {
		if !r.discordUntil.IsZero() && !now.Before(r.discordUntil) {
			r.discordOn = false
			r.discordUntil = time.Time{}
		} else {
			out = append(out, r.discord...)
		}
	}
	sort.Strings(out)
	return out
}

func (r *metaReserve) pacHostsLocked() []string {
	if r.youtubeGateway && r.tunnel == nil {
		return r.youtube
	}
	return r.tunneledLocked()
}

func (r *metaReserve) metaPendingLocked() bool {
	for _, until := range r.until {
		if r.now().Before(until) {
			return true
		}
	}
	return false
}

func metaOpenFailure(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded) && errors.Is(err, errWARPRegister):
		return "registration_timeout"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, errWARPRegister):
		return "registration_error"
	default:
		return "tunnel_open_error"
	}
}

func (r *metaReserve) statusLocked() metaReserveStatus {
	s := metaReserveStatus{State: "waiting_threshold", Threshold: metaStallLimit, WindowSec: int(metaStallWindow.Seconds())}
	now := r.now()
	if len(r.domains) == 0 {
		s.State = "disabled"
		return s
	}
	for _, stalls := range r.stalls {
		n := 0
		for _, at := range stalls {
			if now.Sub(at) < metaStallWindow {
				n++
			}
		}
		s.Stalls = max(s.Stalls, n)
	}
	if !r.metaPendingLocked() {
		return s
	}
	s.Stalls = s.Threshold
	switch {
	case r.blocked:
		s.State = "foreign_proxy"
	case r.installed && r.tunnel != nil:
		s.State = "active"
	case r.failureReason != "" && now.Before(r.retryAt):
		s.State, s.Reason, s.RetryAt = "tunnel_failed", r.failureReason, r.retryAt.UTC()
	default:
		s.State = "starting"
	}
	return s
}

func (r *metaReserve) emitStatus() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.ctx.Err() != nil {
		return
	}
	status := r.statusLocked()
	if status != r.lastStatus {
		r.lastStatus = status
		writeMetaReserveStatus(filepath.Dir(r.file), status, r.log)
	}
}

func (r *metaReserve) gatewayPACNeedsWARPLocked() bool {
	return r.installed && r.youtubeGateway && r.metaPendingLocked()
}

// Stall засчитывает домену сорванное соединение. Вызывается с горячего пути
// перехвата, поэтому сам ничего не ждёт.
func (r *metaReserve) Stall(sni string) {
	d := r.domain(sni)
	if d == "" {
		return
	}
	r.mu.Lock()
	now := r.now()
	if r.closed || now.Before(r.until[d]) {
		r.mu.Unlock()
		return
	}
	kept := r.stalls[d][:0]
	for _, at := range r.stalls[d] {
		if now.Sub(at) < metaStallWindow {
			kept = append(kept, at)
		}
	}
	kept = append(kept, now)
	if len(kept) < metaStallLimit {
		r.stalls[d] = kept
		r.mu.Unlock()
		return
	}
	clear(r.stalls)
	for _, host := range r.domains {
		r.until[host] = now.Add(metaHostTTL)
	}
	r.mu.Unlock()
	r.log.Warn("резерв Instagram: соединения срываются под обходом, Instagram и Threads переводятся в WARP", "домен", d, "на", metaHostTTL.String())
	go func() {
		r.persist()
		if r.engage() {
			r.log.Info("резерв Instagram: Instagram и Threads идут через WARP", "доменов", len(r.domains))
		}
	}()
}

// engage поднимает туннель и прописывает сценарий. Пока в Windows стоит чужой
// прокси, браузер до туннеля не дойдёт — туннель не поднимается.
func (r *metaReserve) engage() bool {
	if r.held() {
		return false
	}
	return r.waitTunnel() && r.publish()
}

func foreignSettings(current internetSettings, prefix string) bool {
	ours := strings.HasPrefix(current.AutoConfigURL, prefix)
	return (current.AutoConfigURL != "" && !ours) || (current.ProxyEnable != 0 && current.ProxyServer != "")
}

// held — в Windows стоит чужой прокси; резерв ждёт, пока его уберут.
// При активном прозрачном TCP-редиректе (gvisor) настройки WinINET PAC не
// используются, поэтому чужой PAC/прокси резерв не блокирует.
func (r *metaReserve) held() bool {
	r.mu.Lock()
	tr := r.transparent
	r.mu.Unlock()
	if tr != nil && tr.Active() {
		return false
	}
	current, err := r.settings.Snapshot()
	if err != nil || !foreignSettings(current, r.prefix) {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.blocked && !r.closed {
		r.blocked = true
		r.log.Warn("резерв Instagram: в Windows уже настроен свой прокси или сценарий, он не тронут; домены остаются на прямом пути")
		go r.republish()
	}
	return true
}

// waitTunnel поднимает туннель и ждёт его готовности.
func (r *metaReserve) waitTunnel() bool {
	r.mu.Lock()
	gatewayReady := r.youtubeGateway
	needsWARP := r.metaPendingLocked()
	r.mu.Unlock()
	if gatewayReady {
		if needsWARP {
			r.ensure()
		}
		return true
	}
	r.ensure()
	deadline := time.Now().Add(4 * time.Minute)
	for {
		r.mu.Lock()
		ready, closed := r.tunnel != nil, r.closed
		r.mu.Unlock()
		if ready {
			return true
		}
		if closed || r.ctx.Err() != nil || time.Now().After(deadline) {
			return false
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// ensure поднимает туннель в фоне: соединения клиента подъёма не ждут.
func (r *metaReserve) ensure() {
	r.mu.Lock()
	if r.closed || r.tunnel != nil || r.opening || r.now().Before(r.retryAt) {
		r.mu.Unlock()
		return
	}
	r.opening = true
	r.mu.Unlock()
	go func() {
		tn, err := r.open(r.ctx)
		r.mu.Lock()
		r.opening = false
		if err == nil && r.closed {
			r.mu.Unlock()
			_ = tn.Close()
			return
		}
		if err != nil {
			if r.retryWait == 0 {
				r.retryWait = metaTunnelRetry
			} else {
				r.retryWait = min(2*r.retryWait, metaTunnelRetryMax)
			}
			wait := r.retryWait
			r.retryAt = r.now().Add(wait)
			r.failureReason = metaOpenFailure(err)
			reason := r.failureReason
			r.mu.Unlock()
			r.log.Warn("резерв Instagram: туннель WARP не поднялся, домены остаются на прямом пути", "reason", reason, "повтор_через", wait.String())
			return
		}
		r.tunnel, r.retryWait = tn, 0
		r.failureReason = ""
		refresh := r.gatewayPACNeedsWARPLocked()
		r.mu.Unlock()
		r.log.Info("резерв Instagram: туннель WARP готов")
		if refresh {
			r.publish()
		}
	}()
}

// Dial ведёт соединение прямым путём, а домен группы, ушедший в резерв, —
// через туннель. Узлы вне группы в туннель не попадают никогда.
func (r *metaReserve) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return r.direct(ctx, network, addr)
	}
	youtube := r.youtubeDomain(host)
	reserveCtx := ctx
	if youtube {
		r.mu.Lock()
		selected, gateway := r.youtubeOn && r.youtubeGateway, r.gateway
		active := r.youtubeOn
		r.mu.Unlock()
		// В Windows все попытки делят один дедлайн. Оставляем время на прямой путь.
		if end, ok := ctx.Deadline(); ok && active {
			var cancel context.CancelFunc
			reserveCtx, cancel = context.WithDeadline(ctx, end.Add(-min(2*time.Second, time.Until(end)/5)))
			defer cancel()
		}
		if selected {
			dctx, cancel := context.WithTimeout(reserveCtx, 5*time.Second)
			conn, err := gateway.DialContext(dctx, network, addr)
			cancel()
			if err == nil {
				r.noteYouTube(host)
				return conn, nil
			}
		}
	}
	if tn := r.routed(host); tn != nil {
		if conn, err := r.viaTunnel(reserveCtx, tn, network, addr, youtube); err == nil {
			r.noteYouTube(host)
			return conn, nil
		}
	}
	return r.direct(ctx, network, addr)
}

func (r *metaReserve) noteYouTube(host string) {
	if r.youtubeDomain(host) {
		r.mu.Lock()
		note := r.onYouTube
		r.mu.Unlock()
		if note != nil {
			note(host)
		}
	}
}

func (r *metaReserve) routed(host string) metaDialer {
	if r.youtubeDomain(host) {
		r.mu.Lock()
		on, tn := r.youtubeOn, r.tunnel
		r.mu.Unlock()
		if on && tn == nil {
			r.ensure()
		}
		if !on {
			return nil
		}
		return tn
	}
	if r.discordDomain(host) {
		r.mu.Lock()
		on, until, tn := r.discordOn, r.discordUntil, r.tunnel
		if on && !until.IsZero() && !r.now().Before(until) {
			r.discordOn = false
			r.discordUntil = time.Time{}
			r.mu.Unlock()
			if r.log != nil {
				r.log.Info("резерв Discord: срок резерва истёк, Discord снова пробуется напрямую")
			}
			go func() { r.clearDiscordPersist(); r.publish() }()
			return nil
		}
		r.mu.Unlock()
		if on && tn == nil {
			r.ensure()
		}
		if !on {
			return nil
		}
		return tn
	}
	d := r.domain(host)
	if d == "" {
		return nil
	}
	r.mu.Lock()
	until, ok := r.until[d]
	if !ok {
		r.mu.Unlock()
		return nil
	}
	if !r.now().Before(until) {
		delete(r.until, d)
		r.mu.Unlock()
		r.log.Info("резерв Instagram: домен снова пробуется напрямую", "домен", d)
		go func() { r.persist(); r.publish() }()
		return nil
	}
	tn := r.tunnel
	r.mu.Unlock()
	if tn == nil {
		r.ensure()
	}
	return tn
}

func (r *metaReserve) viaTunnel(ctx context.Context, tn metaDialer, network, addr string, youtube bool) (net.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := tn.DialContext(dctx, network, addr)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil {
		if r.tunnel == tn {
			r.broken = 0
		}
		return conn, nil
	}
	// A single destination (including Discord) can fail while YouTube is
	// still streaming over this tunnel. Let check verify the shared tunnel.
	if youtube || r.youtubeOn || ctx.Err() != nil || r.tunnel != tn {
		return nil, err
	}
	r.broken++
	r.log.Warn("резерв Instagram: соединение через WARP не установлено", "адрес", addr, "err", err)
	if r.broken >= metaBrokenDials {
		r.broken = 0
		r.tunnel = nil
		r.retryAt = time.Time{}
		refresh := r.gatewayPACNeedsWARPLocked()
		go func() {
			_ = tn.Close()
			if refresh {
				r.publish()
			}
			r.ensure()
		}()
		r.log.Warn("резерв Instagram: туннель перестал отвечать и будет поднят заново")
	}
	return nil, err
}

// metaPACGuardEvery — как часто проверяется, что сценарий резерва ещё стоит в
// Windows. VPN-клиенты (Happ) при включении затирают его своим прокси, а при
// выключении сценарий сами не возвращают.
const metaPACGuardEvery = 5 * time.Second

// watch проверяет туннель резерва и сценарий в Windows, пока движок работает.
func (r *metaReserve) watch() {
	tick := time.NewTicker(metaHealthEvery)
	defer tick.Stop()
	guard := time.NewTicker(metaPACGuardEvery)
	defer guard.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-tick.C:
			r.check()
		case <-guard.C:
			r.guardPAC()
			r.emitStatus()
		}
	}
}

// guardPAC ставит сценарий заново, если его убрала другая программа. Если на
// его месте чужой прокси, publish не трогает его и ждёт, пока прокси уберут.
func (r *metaReserve) guardPAC() {
	r.mu.Lock()
	skip := !r.installed || r.closed || r.blocked || r.refused || (r.transparent != nil && r.transparent.Active())
	r.mu.Unlock()
	if skip {
		return
	}
	current, err := r.settings.Snapshot()
	if err != nil || strings.HasPrefix(current.AutoConfigURL, r.prefix) {
		return
	}
	r.mu.Lock()
	r.installed = false
	r.mu.Unlock()
	r.log.Warn("резерв Instagram: сценарий прокси убран из Windows другой программой, ставлю заново")
	r.publish()
}

// check заменяет туннель, через который идут домены группы, если он перестал
// отвечать. Старый закрывается до подъёма нового: туннели одного устройства
// WARP отбирают сессию друг у друга.
func (r *metaReserve) check() {
	if len(r.tunneled()) == 0 {
		return
	}
	r.mu.Lock()
	tn := r.tunnel
	busy := tn == nil || r.closed || r.opening
	retry := tn == nil && r.gatewayPACNeedsWARPLocked()
	r.mu.Unlock()
	if retry {
		r.ensure()
	}
	if busy || r.tunnelAlive(tn) || r.ctx.Err() != nil {
		return
	}
	r.mu.Lock()
	if r.tunnel != tn || r.closed || r.opening {
		r.mu.Unlock()
		return
	}
	r.tunnel, r.broken, r.retryAt = nil, 0, time.Time{}
	refresh := r.gatewayPACNeedsWARPLocked()
	r.mu.Unlock()
	_ = tn.Close()
	if refresh {
		r.publish()
	}
	r.log.Warn("резерв Instagram: туннель WARP перестал отвечать, поднимаю новый")
	r.ensure()
}

// tunnelAlive — через туннель проходит HTTPS (две попытки).
func (r *metaReserve) tunnelAlive(tn metaDialer) bool {
	for range 2 {
		pctx, cancel := context.WithTimeout(r.ctx, tunnel.HTTPSProbeTimeout)
		err := r.probeHealth(pctx, tn)
		cancel()
		if err == nil {
			return true
		}
		if r.ctx.Err() != nil {
			return true
		}
	}
	return false
}

// publish прописывает сценарий в Windows или убирает его, когда доменов в
// резерве не осталось. Адрес каждый раз новый: по смене адреса браузер
// перечитывает список.
func (r *metaReserve) publish() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.refused || r.closed {
		return false
	}
	hosts := r.pacHostsLocked()
	if r.transparent != nil && r.transparent.Active() {
		r.transparent.SetDomains(hosts)
		wasInstalled := r.installed
		r.installed = len(hosts) > 0
		r.youtubePublished = r.installed && r.youtubeOn && len(r.youtube) > 0
		r.blocked = false
		if r.installed && !wasInstalled {
			r.log.Info("резерв сайтов: включён прозрачный TCP-редирект (WinDivert <-> gvisor) без изменения системного PAC Windows", "доменов", len(hosts))
		} else if !r.installed && wasInstalled {
			r.log.Info("резерв сайтов: прозрачный TCP-редирект очищен, все домены снова идут напрямую")
		}
		return r.installed
	}
	current, err := r.settings.Snapshot()
	if err != nil {
		r.refused = true
		r.log.Warn("резерв Instagram: настройки прокси Windows не читаются, домены остаются на прямом пути", "err", err)
		return false
	}
	ours := strings.HasPrefix(current.AutoConfigURL, r.prefix)
	if foreignSettings(current, r.prefix) {
		// Чужой прокси могут выключить (VPN-клиент отключили): тогда сценарий ставится без перезапуска.
		if !r.blocked {
			r.blocked = true
			r.log.Warn("резерв Instagram: в Windows уже настроен свой прокси или сценарий, он не тронут; домены остаются на прямом пути")
			go r.republish()
		}
		return false
	}
	r.blocked = false
	url := ""
	if len(hosts) > 0 {
		r.version++
		url = fmt.Sprintf("%s?v=%d", r.prefix, r.version)
	} else if !ours {
		return false
	}
	if err = r.settings.SetAutoConfigURL(url); err == nil {
		err = r.settings.Notify()
	}
	if err != nil {
		r.log.Warn("резерв Instagram: сценарий прокси не установлен", "err", err)
		return false
	}
	// Браузер после смены сценария переоткрывает соединения разом; этот
	// всплеск не должен выглядеть для автоподбора YouTube как плохой профиль.
	youtubeFlakyQuiet.Store(time.Now().Add(youtubeFlakyQuietFor).Unix())
	if url != "" && !r.installed {
		r.log.Info("резерв Instagram: в Windows прописан сценарий прокси только для доменов Instagram и Threads; при выходе он убирается", "адрес", r.prefix)
	}
	r.installed = url != ""
	r.youtubePublished = r.installed && r.youtubeOn && len(r.youtube) > 0
	return r.installed
}

// republish ждёт, пока чужой прокси уберут из Windows, и ставит сценарий.
func (r *metaReserve) republish() {
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-time.After(r.foreignRetry):
		}
		if current, err := r.settings.Snapshot(); err == nil && foreignSettings(current, r.prefix) {
			continue
		}
		installed := r.waitTunnel() && r.publish()
		r.mu.Lock()
		done := r.closed || r.refused || !r.blocked
		r.mu.Unlock()
		if done {
			if installed {
				r.log.Info("резерв Instagram: чужой прокси убран, Instagram и Threads идут через WARP")
			}
			return
		}
	}
}

// PAC возвращает сценарий: домены резерва — через локальный прокси, с прямым
// путём про запас, всё остальное — напрямую.
func (r *metaReserve) PAC() string {
	r.mu.Lock()
	hosts := r.pacHostsLocked()
	r.mu.Unlock()
	var b strings.Builder
	b.WriteString("function FindProxyForURL(url, host) {\n  host = host.toLowerCase();\n")
	if len(hosts) > 0 {
		b.WriteString("  if (shExpMatch(url, \"https://*\") && (\n")
		for i, host := range hosts {
			if i > 0 {
				b.WriteString(" ||\n")
			}
			fmt.Fprintf(&b, "      host == %q || dnsDomainIs(host, %q)", host, "."+host)
		}
		fmt.Fprintf(&b, ")) {\n    return \"PROXY %s; DIRECT\";\n  }\n", r.listen)
	}
	b.WriteString("  return \"DIRECT\";\n}\n")
	return b.String()
}

// Close опускает туннель, останавливает прозрачный TCP-редирект и убирает
// сценарий из Windows, если он всё ещё наш.
func (r *metaReserve) Close() {
	r.mu.Lock()
	r.closed = true
	tn := r.tunnel
	r.tunnel = nil
	tr := r.transparent
	r.transparent = nil
	installed := r.installed
	r.installed = false
	r.mu.Unlock()
	if tr != nil {
		tr.SetDomains(nil)
		tr.Close()
	}
	if tn != nil {
		_ = tn.Close()
	}
	if !installed || tr != nil {
		return
	}
	if current, err := r.settings.Snapshot(); err == nil && strings.HasPrefix(current.AutoConfigURL, r.prefix) {
		_ = r.settings.SetAutoConfigURL("")
		_ = r.settings.Notify()
	}
}

// siteHostOK пропускает только обычные имена сайтов: имя попадает в текст
// сценария, поэтому посторонних символов в нём быть не должно.
func siteHostOK(host string) bool {
	if host == "" || len(host) > 253 || !strings.Contains(host, ".") || net.ParseIP(host) != nil {
		return false
	}
	for _, c := range host {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

// metaReserveDomains — домены групп Instagram, входящих в радиус. Пусто, если
// сервис выключен или не выбран: тогда резерв не создаётся вовсе.
func metaReserveDomains(groups map[string][]string, selected []string) []string {
	var out []string
	for name, domains := range groups {
		if groupService(name) != serviceInstagram {
			continue
		}
		chosen := len(selected) == 0
		for _, s := range selected {
			chosen = chosen || s == name
		}
		if chosen {
			out = append(out, domains...)
		}
	}
	sort.Strings(out)
	return out
}
