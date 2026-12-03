package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/internal/config"
	"github.com/fitting-1c/evasion/internal/tunnel"
	"github.com/fitting-1c/evasion/internal/warp"
)

// Последняя ступень лестницы: узел, который не пробивается ни сменой
// стратегии, ни другим адресом, уходит в туннель Cloudflare WARP. Туннель
// живёт внутри процесса и маршрутов системы не меняет: в него попадают только
// соединения узлов, набравших срывы; остальное идёт прямым путём.
const (
	warpFailWindow    = 2 * time.Minute
	warpFailLimit     = 6                // очков срыва за окно, после которых узел уходит в туннель
	warpDialWeight    = 3                // соединение не установлено вовсе: два таких подряд — уже туннель
	warpStallWeight   = 1                // узел замолчал: ротация стратегий ещё может помочь
	warpStallGap      = 2 * time.Second  // пачка обрывов одного узла считается одним срывом
	warpHostTTL       = 30 * time.Minute // после этого узел снова пробуется напрямую
	warpRetry         = 3 * time.Minute  // пауза после неудачного подъёма туннеля
	warpPortWait      = 3 * time.Second
	warpProbeAddr     = "1.1.1.1:443"
	warpRegisterHost  = "api.cloudflareclient.com"
	warpRegisterTries = 8
	warpRegisterWait  = 12 * time.Second
	warpBrokenDials   = 3 // столько отказов подряд — проверяем сам туннель
)

type warpDialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	Close() error
}

type warpHost struct {
	points    []warpPoint
	lastStall time.Time
	until     time.Time
}

type warpPoint struct {
	at     time.Time
	weight int
}

type warpRoute struct {
	direct func(context.Context, string, string) (net.Conn, error)
	open   func(context.Context) (warpDialer, error)
	log    *slog.Logger
	now    func() time.Time

	mu      sync.Mutex
	hosts   map[string]*warpHost
	tunnel  warpDialer
	opening bool
	retryAt time.Time
	broken  int
	probing bool
	carried map[string]bool // узлы, о соединении которых через туннель уже записано
	// file — где запомнены узлы, ушедшие в туннель: после перезапуска Evasion
	// они сразу идут через WARP, а не набирают срывы заново (это минута
	// нерабочего Discord при каждом включении).
	file string
}

// warpHostsFile — узлы, ведомые через WARP, со сроком.
const warpHostsFile = "warp-hosts.json"

func newWARPRoute(dir string, direct func(context.Context, string, string) (net.Conn, error), logger *slog.Logger) *warpRoute {
	r := &warpRoute{direct: direct, log: logger, now: time.Now, hosts: map[string]*warpHost{}}
	if dir != "" {
		r.file = filepath.Join(dir, warpHostsFile)
	}
	r.open = func(ctx context.Context) (warpDialer, error) { return openWARP(ctx, dir, logger) }
	r.restore()
	return r
}

// restore поднимает запомненные узлы, срок которых не истёк.
func (r *warpRoute) restore() {
	if r.file == "" {
		return
	}
	data, err := os.ReadFile(r.file)
	if err != nil {
		return
	}
	var saved map[string]time.Time
	if json.Unmarshal(data, &saved) != nil {
		return
	}
	now := r.now()
	var names []string
	for host, until := range saved {
		if now.Before(until) {
			r.host(host).until = until
			names = append(names, host)
		}
	}
	if len(names) > 0 && r.log != nil {
		r.log.Info("резерв WARP: узлы из прошлого запуска сразу идут через туннель", "узлы", names)
	}
}

// Prewarm поднимает туннель сразу, если есть запомненные узлы: первое же
// соединение к ним пойдёт через WARP, без ожидания.
func (r *warpRoute) Prewarm(ctx context.Context) {
	r.mu.Lock()
	need := false
	now := r.now()
	for _, h := range r.hosts {
		if now.Before(h.until) {
			need = true
		}
	}
	r.mu.Unlock()
	if need {
		r.ensure(ctx)
	}
}

// persist записывает узлы, ведомые через туннель. Вызывается без r.mu.
func (r *warpRoute) persist() {
	if r.file == "" {
		return
	}
	r.mu.Lock()
	saved := map[string]time.Time{}
	now := r.now()
	for host, h := range r.hosts {
		if now.Before(h.until) {
			saved[host] = h.until
		}
	}
	r.mu.Unlock()
	data, err := json.Marshal(saved)
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(r.file), 0o755)
	_ = os.WriteFile(r.file, data, 0o644)
}

// Dial ведёт соединение прямым путём, а узел, набравший срывы, — через туннель.
func (r *warpRoute) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return r.direct(ctx, network, addr)
	}
	if tn := r.routed(ctx, host); tn != nil {
		if conn, err := r.viaTunnel(ctx, tn, network, addr); err == nil {
			return conn, nil
		}
	}
	conn, err := r.direct(ctx, network, addr)
	if err == nil || ctx.Err() != nil || !warpWorthy(err) {
		return conn, err
	}
	r.fail(ctx, host, warpDialWeight, "соединение не установлено")
	if tn := r.routed(ctx, host); tn != nil {
		if conn, terr := r.viaTunnel(ctx, tn, network, addr); terr == nil {
			return conn, nil
		}
	}
	return nil, err
}

// Force переводит узел в туннель сразу, без накопления срывов.
func (r *warpRoute) Force(ctx context.Context, host string) {
	r.mu.Lock()
	r.host(host).until = r.now().Add(warpHostTTL)
	r.mu.Unlock()
	r.persist()
	r.ensure(ctx)
}

// Ready сообщает, что туннель поднят и проверен.
func (r *warpRoute) Ready() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.tunnel != nil
}

// Stall засчитывает узлу соединение, оборванное из-за молчания.
func (r *warpRoute) Stall(ctx context.Context, host string) {
	r.mu.Lock()
	h := r.host(host)
	now := r.now()
	recent := now.Sub(h.lastStall) < warpStallGap
	if !recent {
		h.lastStall = now
	}
	r.mu.Unlock()
	if !recent {
		r.fail(ctx, host, warpStallWeight, "узел молчит при любой стратегии")
	}
}

// Tunneled — узлы, которые сейчас ведутся через туннель.
func (r *warpRoute) Tunneled() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	var out []string
	for host, h := range r.hosts {
		if now.Before(h.until) {
			out = append(out, host)
		}
	}
	return out
}

// lookup — запись узла или ближайшего родительского домена, уведённого в
// туннель целиком (scontent-x.cdninstagram.com → cdninstagram.com).
func (r *warpRoute) lookup(host string) *warpHost {
	if h := r.hosts[host]; h != nil {
		return h
	}
	for name := host; ; {
		i := strings.IndexByte(name, '.')
		if i < 0 {
			return nil
		}
		name = name[i+1:]
		if !strings.Contains(name, ".") {
			return nil
		}
		if h := r.hosts[name]; h != nil && r.now().Before(h.until) {
			return h
		}
	}
}

func (r *warpRoute) host(name string) *warpHost {
	h := r.hosts[name]
	if h == nil {
		if len(r.hosts) >= 512 {
			return &warpHost{}
		}
		h = &warpHost{}
		r.hosts[name] = h
	}
	return h
}

func (r *warpRoute) fail(ctx context.Context, host string, weight int, reason string) {
	r.mu.Lock()
	h := r.host(host)
	now := r.now()
	if now.Before(h.until) {
		r.mu.Unlock()
		return
	}
	kept := h.points[:0]
	total := weight
	for _, p := range h.points {
		if now.Sub(p.at) < warpFailWindow {
			kept = append(kept, p)
			total += p.weight
		}
	}
	h.points = append(kept, warpPoint{now, weight})
	if total < warpFailLimit {
		r.mu.Unlock()
		return
	}
	h.points = nil
	h.until = now.Add(warpHostTTL)
	r.mu.Unlock()
	r.log.Warn("резерв WARP: узел переводится в туннель", "узел", host, "причина", reason, "на", warpHostTTL.String())
	r.persist()
	r.ensure(ctx)
}

// routed возвращает туннель, если узел сейчас ведётся через него и туннель поднят.
func (r *warpRoute) routed(ctx context.Context, host string) warpDialer {
	r.mu.Lock()
	h := r.lookup(host)
	if h == nil || h.until.IsZero() {
		r.mu.Unlock()
		return nil
	}
	if !r.now().Before(h.until) {
		h.until = time.Time{}
		r.mu.Unlock()
		r.log.Info("резерв WARP: узел снова пробуется напрямую", "узел", host)
		return nil
	}
	tn := r.tunnel
	r.mu.Unlock()
	if tn == nil {
		r.ensure(ctx)
	}
	return tn
}

func (r *warpRoute) viaTunnel(ctx context.Context, tn warpDialer, network, addr string) (net.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := tn.DialContext(dctx, network, addr)
	r.mu.Lock()
	if r.tunnel != tn {
		r.mu.Unlock()
		return conn, err
	}
	if err == nil {
		r.broken = 0
		if host, _, splitErr := net.SplitHostPort(addr); splitErr == nil && !r.carried[host] {
			if r.carried == nil || len(r.carried) >= 1024 {
				r.carried = map[string]bool{}
			}
			r.carried[host] = true
			r.log.Info("резерв WARP: узел соединился через туннель", "узел", host)
		}
		r.mu.Unlock()
		return conn, nil
	}
	if ctx.Err() != nil {
		r.mu.Unlock()
		return nil, err
	}
	r.broken++
	probe := r.broken >= warpBrokenDials && !r.probing
	if probe {
		r.probing = true
	}
	r.mu.Unlock()
	r.log.Warn("резерв WARP: соединение через туннель не установлено", "адрес", addr, "err", err)
	if probe {
		r.checkTunnel(ctx, tn)
	}
	return nil, err
}

func (r *warpRoute) checkTunnel(ctx context.Context, tn warpDialer) {
	pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), warpPortWait)
	conn, err := tn.DialContext(pctx, "tcp", warpProbeAddr)
	cancel()
	if conn != nil {
		_ = conn.Close()
	}
	r.mu.Lock()
	r.probing = false
	if r.tunnel != tn {
		r.mu.Unlock()
		return
	}
	drop := err != nil && r.broken >= warpBrokenDials
	r.broken = 0
	if drop {
		r.tunnel = nil
		r.retryAt = r.now().Add(time.Minute)
		_ = tn.Close()
	}
	r.mu.Unlock()
	if drop {
		r.log.Warn("резерв WARP: туннель перестал отвечать и будет поднят заново")
	}
}

// ensure поднимает туннель в фоне: соединения клиента подъёма не ждут.
func (r *warpRoute) ensure(ctx context.Context) {
	r.mu.Lock()
	if r.tunnel != nil || r.opening || r.now().Before(r.retryAt) {
		r.mu.Unlock()
		return
	}
	r.opening = true
	r.mu.Unlock()
	go func() {
		tn, err := r.open(context.WithoutCancel(ctx))
		r.mu.Lock()
		r.opening = false
		if err != nil {
			r.retryAt = r.now().Add(warpRetry)
			r.mu.Unlock()
			r.log.Error("резерв WARP: туннель не поднялся, узлы остаются на прямом пути", "err", err, "повтор_через", warpRetry.String())
			return
		}
		if r.now().Before(r.retryAt) {
			r.mu.Unlock()
			_ = tn.Close()
			return
		}
		r.tunnel = tn
		r.mu.Unlock()
	}()
}

func (r *warpRoute) Close() {
	r.mu.Lock()
	tn := r.tunnel
	r.tunnel = nil
	r.retryAt = r.now().Add(24 * time.Hour)
	r.mu.Unlock()
	if tn != nil {
		_ = tn.Close()
	}
}

// warpWorthy отличает недоступный адрес от ошибки, которую туннель не лечит.
func warpWorthy(err error) bool {
	var dns *net.DNSError
	return !errors.As(err, &dns) && !errors.Is(err, context.Canceled)
}

// openWARP регистрирует устройство при первом обращении, подбирает порт, на
// котором провайдер пропускает WARP, и проверяет туннель настоящим соединением.
// warpReserveObfsFile — с какой маскировкой туннель резерва поднялся в прошлый
// раз: следующий подъём начинается с неё.
const warpReserveObfsFile = "warp-reserve-obfs.json"

// warpReserveBatch — сколько портов WARP пробуется одновременно: по одному
// перебор 41 порта занимал до двух минут на каждую маскировку.
const warpReserveBatch = 8

// openWARP поднимает туннель резерва. Обычный WireGuard ТСПУ во многих сетях
// гасит по сигнатуре рукопожатия, поэтому после него пробуются те же
// маскировки, что у резерва звонков Telegram (мусорные пакеты, мимикрия под
// QUIC и DNS). Рабочая маскировка запоминается.
func openWARP(ctx context.Context, dir string, logger *slog.Logger) (warpDialer, error) {
	profiles := append([]tunnel.Obfuscation{{}}, tunnel.WARPObfuscationProfiles...)
	if data, err := os.ReadFile(filepath.Join(dir, warpReserveObfsFile)); err == nil {
		var saved struct{ Name string }
		if json.Unmarshal(data, &saved) == nil {
			for i, p := range profiles {
				if p.Name == saved.Name && i > 0 {
					profiles = append([]tunnel.Obfuscation{p}, append(profiles[:i:i], profiles[i+1:]...)...)
					break
				}
			}
		}
	}
	var lastErr error
	for _, obfs := range profiles {
		tn, err := openWARPTunnelFile(ctx, dir, warpStateFile, warpPortWait, warpReserveBatch, obfs, false, false, false, nil, logger)
		if err == nil {
			if data, err := json.Marshal(struct{ Name string }{obfs.Name}); err == nil {
				_ = os.WriteFile(filepath.Join(dir, warpReserveObfsFile), data, 0o644)
			}
			return tn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
		logger.Info("резерв WARP: не поднялся с этой маскировкой, следующая", "маскировка", obfuscationLabel(obfs), "err", err)
	}
	return nil, lastErr
}

// errWARPRegister — устройство WARP не зарегистрировалось. Маскировка туннеля
// на регистрацию не влияет, поэтому перебор профилей при ней бесполезен.
var errWARPRegister = errors.New("регистрация")

func openWARPTunnelFile(ctx context.Context, dir, stateFile string, portWait time.Duration, parallelBatch int, obfs tunnel.Obfuscation, multiHost, retryDiscovery, verifyUDP bool, exclude map[string]struct{}, logger *slog.Logger) (*tunnel.Tunnel, error) {
	path := filepath.Join(dir, stateFile)
	acc, err := loadWARPAccount(path)
	if err != nil {
		logger.Info("резерв WARP: регистрация устройства")
		// Провайдер может резать сам узел регистрации по имени. Он входит в
		// радиус обхода, и каждый срыв сдвигает ротацию стратегий, поэтому
		// попыток несколько и каждая короткая.
		for attempt := 1; attempt <= warpRegisterTries; attempt++ {
			rctx, cancel := context.WithTimeout(ctx, warpRegisterWait)
			transport := &http.Transport{TLSHandshakeTimeout: warpRegisterWait / 2, DisableKeepAlives: true}
			acc, err = warp.Register(rctx, &http.Client{Timeout: warpRegisterWait, Transport: transport})
			cancel()
			transport.CloseIdleConnections()
			if err == nil || ctx.Err() != nil {
				break
			}
			logger.Info("резерв WARP: регистрация не прошла, повтор на другой стратегии", "попытка", attempt, "err", err)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errWARPRegister, err)
		}
		if err = saveWARPAccount(path, acc); err != nil {
			return nil, err
		}
	}
	started := time.Now()
	quiet := slog.New(slog.DiscardHandler)
	opts := tunnel.Options{Account: acc, Logger: quiet, Obfuscation: obfs, VerifyUDP: multiHost || verifyUDP}
	var tn *tunnel.Tunnel
	if multiHost {
		endpoints := telegramWARPDiscoveryEndpoints(acc.PeerEndpoint, exclude, retryDiscovery)
		logger.Info("резерв WARP: перебор адресов", "адресов", len(endpoints), "параллельно", max(1, parallelBatch), "маскировка", obfuscationLabel(obfs), "мусор", obfs.Junk, "исключено", len(exclude))
		tn, err = selectTelegramWARP(ctx, endpoints, parallelBatch, func(ctx context.Context, candidates []string, batch int) (*tunnel.Tunnel, error) {
			if len(candidates) == 1 {
				logger.Info("резерв WARP: отдельное подключение для звонка", "пир", candidates[0])
			}
			return tunnel.OpenWithFallbackEndpoints(ctx, opts, candidates, portWait, batch)
		})
	} else {
		ports := warpPorts(acc.PeerEndpoint)
		logger.Info("резерв WARP: перебор портов", "портов", len(ports), "параллельно", max(1, parallelBatch), "пир", acc.PeerEndpoint)
		tn, err = tunnel.OpenWithFallbackParallel(ctx, opts, ports, portWait, parallelBatch)
	}
	if err != nil {
		return nil, fmt.Errorf("провайдер не пропускает WARP ни на одном порту: %w", err)
	}
	if !multiHost {
		pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		conn, err := tn.DialContext(pctx, "tcp", warpProbeAddr)
		cancel()
		if err != nil {
			_ = tn.Close()
			return nil, fmt.Errorf("туннель поднят, но соединение через него не проходит: %w", err)
		}
		_ = conn.Close()
	}
	// Рабочий порт запоминается: следующий подъём начнётся с него.
	if endpoint := tn.Endpoint(); endpoint != "" && endpoint != acc.PeerEndpoint {
		acc.PeerEndpoint = endpoint
		if err := saveWARPAccount(path, acc); err != nil {
			logger.Warn("резерв WARP: рабочий порт не сохранён", "err", err)
		}
	}
	logger.Info("резерв WARP: туннель готов", "пир", tn.Endpoint(), "маскировка", obfuscationLabel(obfs), "подъём_мс", time.Since(started).Milliseconds())
	return tn, nil
}

func obfuscationLabel(o tunnel.Obfuscation) string {
	if o.Name != "" {
		return o.Name
	}
	if o.Junk > 0 {
		return "junk"
	}
	return "нет"
}

type warpCandidateSession interface {
	Endpoint() string
	Close() error
}

const warpDiscoverySettle = 40 * time.Millisecond

func selectTelegramWARP[T warpCandidateSession](ctx context.Context, endpoints []string, batch int, open func(context.Context, []string, int) (T, error)) (T, error) {
	if len(endpoints) < 2 || batch <= 1 {
		return open(ctx, endpoints, 1)
	}
	preferred, err := open(ctx, endpoints[:1], 1)
	if err == nil {
		return preferred, nil
	}
	var none T
	if ctx.Err() != nil {
		return none, ctx.Err()
	}
	// Keep the preferred peer as a last fallback in case the first failure
	// was brief. Discovery sessions all share one WireGuard identity.
	remaining := make([]string, 0, len(endpoints))
	remaining = append(remaining, endpoints[1:]...)
	remaining = append(remaining, endpoints[0])
	discovery, err := open(ctx, remaining, batch)
	if err != nil {
		return none, err
	}
	endpoint := discovery.Endpoint()
	if err := discovery.Close(); err != nil {
		return none, fmt.Errorf("закрытие пробной сессии WARP: %w", err)
	}
	// A same-key handshake immediately after discovery can be rate limited.
	settle := time.NewTimer(warpDiscoverySettle)
	defer settle.Stop()
	select {
	case <-ctx.Done():
		return none, ctx.Err()
	case <-settle.C:
	}
	// Negotiate fresh keys once no discovery session shares the identity.
	return open(ctx, []string{endpoint}, 1)
}

// addWARPRegistrationHost вносит узел регистрации WARP в радиус обхода: там,
// где провайдер режет его по имени, без приёма резерв не поднять вовсе.
func addWARPRegistrationHost(cfg *config.Config) {
	for _, group := range []string{"discord_cdn", "discord"} {
		hosts, ok := cfg.Groups[group]
		if !ok {
			continue
		}
		for _, host := range hosts {
			if host == warpRegisterHost {
				return
			}
		}
		cfg.Groups[group] = append(hosts, warpRegisterHost)
		return
	}
}

// warpMultiHostEndpoints строит список кандидатов "IP:port" по нескольким
// anycast-подсетям Cloudflare WARP (162.159.192-195.* и 188.114.96-99.*),
// чередуя хосты на каждом порту: первый же батч проверяет порт 2408 сразу на
// всех подсетях, а прошлый рабочий адрес идёт самым первым. Адреса из deprioritize
// (недавно переставшие отвечать) переносятся в конец списка как последний резерв,
// чтобы при отказе всех остальных адресов не терять единственный доступный пир.
func warpMultiHostEndpoints(savedEndpoint string, deprioritize map[string]struct{}) []string {
	seen := make(map[string]struct{}, len(tunnel.WARPFallbackHosts)*len(tunnel.WARPTelegramPorts)+1)
	all := make([]string, 0, len(tunnel.WARPFallbackHosts)*len(tunnel.WARPTelegramPorts)+1)
	add := func(ep string) {
		if ep == "" {
			return
		}
		if _, ok := seen[ep]; ok {
			return
		}
		seen[ep] = struct{}{}
		all = append(all, ep)
	}
	if host, _, err := net.SplitHostPort(savedEndpoint); err == nil {
		if _, err := netip.ParseAddr(host); err == nil {
			add(savedEndpoint)
		}
	}
	for _, port := range tunnel.WARPTelegramPorts {
		for _, host := range tunnel.WARPFallbackHosts {
			add(net.JoinHostPort(host, strconv.Itoa(port)))
		}
	}
	if len(deprioritize) == 0 {
		return all
	}
	preferred := make([]string, 0, len(all))
	deferred := make([]string, 0, len(deprioritize))
	for _, ep := range all {
		if _, slow := deprioritize[ep]; slow {
			deferred = append(deferred, ep)
		} else {
			preferred = append(preferred, ep)
		}
	}
	return append(preferred, deferred...)
}

func telegramWARPDiscoveryEndpoints(savedEndpoint string, deprioritize map[string]struct{}, retry bool) []string {
	endpoints := warpMultiHostEndpoints(savedEndpoint, deprioritize)
	if retry {
		deferred := slices.IndexFunc(endpoints, func(endpoint string) bool {
			_, slow := deprioritize[endpoint]
			return slow
		})
		if deferred < 0 {
			deferred = len(endpoints)
		}
		slices.Reverse(endpoints[:deferred])
	}
	return endpoints
}

// warpPorts ставит первым порт, на котором туннель поднимался в прошлый раз.
func warpPorts(endpoint string) []int {
	ports := tunnel.WARPFallbackPorts
	_, text, err := net.SplitHostPort(endpoint)
	if err != nil {
		return ports
	}
	saved, err := strconv.Atoi(text)
	if err != nil || saved == ports[0] {
		return ports
	}
	out := []int{saved}
	for _, port := range ports {
		if port != saved {
			out = append(out, port)
		}
	}
	return out
}

func loadWARPAccount(path string) (*warp.Account, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return warp.UnmarshalAccount(data)
}

func saveWARPAccount(path string, acc *warp.Account) error {
	data, err := acc.Marshal()
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return fmt.Errorf("создание каталога состояния: %w", err)
	}
	if err = os.WriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("сохранение устройства WARP: %w", err)
	}
	return nil
}
