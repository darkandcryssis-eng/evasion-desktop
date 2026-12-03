package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fitting-1c/evasion/internal/discordproxy"
	"github.com/fitting-1c/evasion/internal/ruguard"
	"github.com/fitting-1c/evasion/internal/youtubetune"
)

// Резерв сайтов: соединение с сайтом проходит рукопожатие и замерзает — так
// выглядит ограничение по адресу хостинга, которое приёмами на уровне пакетов
// не снимается. Такой сайт уводится в туннель WARP: движок вносит его в
// сценарий автонастройки прокси Windows, браузер приводит сайт на локальный
// прокси, прокси ведёт его через туннель. Остальные сайты идут напрямую.
const (
	siteStallWindow = 5 * time.Minute
	siteStallLimit  = 3 // зависаний сайта за окно, после которых он уходит в туннель
	// Под приёмом (широкий радиус) зависание сначала лечит ротация стратегий:
	// в туннель сайт уходит, только если не помогла и она.
	siteDesyncLimit = 8
	siteTunnelWait  = 4 * time.Minute
	siteCapacity    = 256
)

// siteStallHook — куда движок перехвата сообщает о зависших соединениях.
var siteStallHook atomic.Pointer[func(sni string, desynced bool)]

// siteForceHook — куда движок сообщает о сервисе, для которого не сработал ни
// один способ обхода: его домены целиком уводятся в туннель.
var siteForceHook atomic.Pointer[func(domains []string, reason string)]

func forceSites(domains []string, reason string) {
	if hook := siteForceHook.Load(); hook != nil {
		(*hook)(domains, reason)
	}
}

func reportSiteStall(sni string, desynced bool) {
	if hook := siteStallHook.Load(); hook != nil {
		(*hook)(sni, desynced)
	}
}

type siteReserve struct {
	ctx      context.Context
	route    *warpRoute
	settings pacSettings
	prefix   string // начало адреса сценария: по нему узнаётся своя запись
	listen   string
	log      *slog.Logger
	now      func() time.Time
	wait     time.Duration
	spotify  bool
	watch    bool

	mu        sync.Mutex
	stalls    map[string][]time.Time
	desynced  map[string]bool
	pending   map[string]bool
	sites     map[string]bool
	version   int
	installed bool
	refused   bool
	original  string
}

func newSiteReserve(ctx context.Context, route *warpRoute, settings pacSettings, listen string, logger *slog.Logger) *siteReserve {
	return newSitePAC(ctx, route, settings, listen, logger, true, false)
}

func newSitePAC(ctx context.Context, route *warpRoute, settings pacSettings, listen string, logger *slog.Logger, sites, spotify bool) *siteReserve {
	s := &siteReserve{ctx: ctx, route: route, settings: settings, listen: listen, prefix: "http://" + listen + "/proxy.pac", spotify: spotify,
		log: logger, now: time.Now, wait: siteTunnelWait, watch: sites,
		stalls: map[string][]time.Time{}, desynced: map[string]bool{}, pending: map[string]bool{}, sites: map[string]bool{}}
	clearStaleSitePAC(settings, listen)
	if !sites {
		return s
	}
	hook := s.Stall
	siteStallHook.Store(&hook)
	force := s.Force
	siteForceHook.Store(&force)
	// Сайты, ушедшие в туннель в прошлый запуск (срок ещё не истёк), сразу
	// снова идут через него: сервис открывается без новой минуты срывов.
	if restored := route.Tunneled(); len(restored) > 0 {
		var sites []string
		for _, host := range restored {
			if siteHostOK(host) && !discordproxy.AllowedHost(host) {
				sites = append(sites, host)
			}
		}
		if len(sites) > 0 {
			go s.Force(sites, "в прошлый запуск сайт шёл через туннель")
		}
	}
	return s
}

// Force уводит домены (с поддоменами) в туннель сразу, без накопления
// зависаний: так приходят сервисы, для которых не сработал ни один способ.
func (s *siteReserve) Force(domains []string, reason string) {
	var hosts []string
	for _, d := range domains {
		host := strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(d), "."), "*.")
		// YouTube сюда приходит от своего автоподбора, когда не помог ни один
		// профиль; Discord ведёт свой прокси и свой резерв.
		if siteHostOK(host) && !ruguard.IsRussian(host) && !discordproxy.AllowedHost(host) {
			hosts = append(hosts, host)
		}
	}
	if len(hosts) == 0 {
		return
	}
	for _, host := range hosts {
		s.route.Force(s.ctx, host)
	}
	deadline := time.Now().Add(s.wait)
	for !s.route.Ready() {
		if s.ctx.Err() != nil {
			return
		}
		if time.Now().After(deadline) {
			s.log.Warn("резерв сайтов: сервис не пробивается, но туннель WARP недоступен", "домены", hosts)
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	s.mu.Lock()
	added := false
	for _, host := range hosts {
		if !s.sites[host] && len(s.sites) < siteCapacity {
			s.sites[host] = true
			added = true
		}
	}
	s.mu.Unlock()
	if added && s.publish() {
		s.log.Warn("резерв сайтов: сервис переведён в WARP", "домены", hosts, "причина", reason)
	}
}

// Stall засчитывает сайту зависшее соединение. Вызывается с горячего пути
// перехвата, поэтому сам ничего не ждёт.
func (s *siteReserve) Stall(sni string, desynced bool) {
	host := strings.TrimSuffix(strings.ToLower(sni), ".")
	// Discord и YouTube ведут свои прокси и своя ротация.
	if !siteHostOK(host) || ruguard.IsRussian(host) || discordproxy.AllowedHost(host) || youtubetune.IsYouTube(host) {
		return
	}
	s.mu.Lock()
	now := s.now()
	if s.pending[host] {
		s.mu.Unlock()
		return
	}
	if _, known := s.stalls[host]; !known && len(s.stalls) >= siteCapacity {
		s.stalls = map[string][]time.Time{}
		s.desynced = map[string]bool{}
	}
	if desynced {
		s.desynced[host] = true
	}
	limit := siteStallLimit
	if s.desynced[host] {
		limit = siteDesyncLimit
	}
	kept := s.stalls[host][:0]
	for _, at := range s.stalls[host] {
		if now.Sub(at) < siteStallWindow {
			kept = append(kept, at)
		}
	}
	kept = append(kept, now)
	if len(kept) < limit || len(s.sites) >= siteCapacity {
		s.stalls[host] = kept
		s.mu.Unlock()
		return
	}
	delete(s.stalls, host)
	delete(s.desynced, host)
	s.pending[host] = true
	s.mu.Unlock()
	go s.take(host)
}

func (s *siteReserve) take(host string) {
	defer func() {
		s.mu.Lock()
		delete(s.pending, host)
		s.mu.Unlock()
	}()
	s.route.Force(s.ctx, host)
	deadline := time.Now().Add(s.wait)
	for !s.route.Ready() {
		if s.ctx.Err() != nil {
			return
		}
		if time.Now().After(deadline) {
			s.log.Warn("резерв сайтов: сайт замерзает после рукопожатия, но туннель WARP недоступен", "сайт", host)
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	s.mu.Lock()
	added := !s.sites[host]
	s.sites[host] = true
	s.mu.Unlock()
	if !added {
		return
	}
	if s.publish() {
		s.log.Warn("резерв сайтов: сайт замерзает после рукопожатия и переведён в WARP", "сайт", host)
	}
}

// publish прописывает сценарий в Windows. Адрес каждый раз новый: по смене
// адреса браузер перечитывает список сайтов.
func (s *siteReserve) publish() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refused {
		return false
	}
	current, err := s.settings.Snapshot()
	if err != nil {
		s.refused = true
		s.log.Warn("резерв сайтов: настройки прокси Windows не читаются, сайты остаются на прямом пути", "err", err)
		return false
	}
	ours := strings.HasPrefix(current.AutoConfigURL, s.prefix)
	if (current.AutoConfigURL != "" && !ours) || (current.ProxyEnable != 0 && current.ProxyServer != "") {
		s.refused = true
		s.log.Warn("резерв сайтов: в Windows уже настроен свой прокси или сценарий, он не тронут; замерзающие сайты остаются на прямом пути")
		return false
	}
	s.version++
	if err = s.settings.SetAutoConfigURL(fmt.Sprintf("%s?v=%d", s.prefix, s.version)); err == nil {
		err = s.settings.Notify()
	}
	if err != nil {
		s.log.Warn("резерв сайтов: сценарий прокси не установлен", "err", err)
		return false
	}
	if !s.installed {
		s.installed = true
		s.log.Info("резерв сайтов: в Windows прописан сценарий прокси только для замерзающих сайтов; при выходе он убирается", "адрес", s.prefix)
	}
	return true
}

// PAC возвращает сценарий: сайты из списка — через локальный прокси, с прямым
// путём про запас, всё остальное — напрямую.
func (s *siteReserve) PAC() string {
	s.mu.Lock()
	hosts := make([]string, 0, len(s.sites))
	for host := range s.sites {
		hosts = append(hosts, host)
	}
	s.mu.Unlock()
	sort.Strings(hosts)
	var b strings.Builder
	b.WriteString("function FindProxyForURL(url, host) {\n  host = host.toLowerCase().replace(/\\.$/, \"\");\n")
	if s.spotify {
		writeSitePACRule(&b, spotifyDomains[:], "PROXY "+s.listen)
	}
	if len(hosts) > 0 {
		writeSitePACRule(&b, hosts, "PROXY "+s.listen+"; DIRECT")
	}
	b.WriteString("  return \"DIRECT\";\n}\n")
	return b.String()
}

func writeSitePACRule(b *strings.Builder, hosts []string, directive string) {
	b.WriteString("  if (shExpMatch(url, \"https://*\") && (\n")
	for i, host := range hosts {
		if i > 0 {
			b.WriteString(" ||\n")
		}
		fmt.Fprintf(b, "      host == %q || dnsDomainIs(host, %q)", host, "."+host)
	}
	fmt.Fprintf(b, ")) {\n    return %q;\n  }\n", directive)
}

// Close убирает сценарий из Windows, если он всё ещё наш.
func (s *siteReserve) Close() {
	if s.watch {
		siteStallHook.Store(nil)
		siteForceHook.Store(nil)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refused = true
	if !s.installed {
		return
	}
	s.installed = false
	if current, err := s.settings.Snapshot(); err == nil && strings.HasPrefix(current.AutoConfigURL, s.prefix) {
		_ = s.settings.SetAutoConfigURL("")
		_ = s.settings.Notify()
	}
}

// siteHostOK пропускает только обычные имена сайтов: имя попадает в текст
// сценария, поэтому посторонних символов в нём быть не должно.
func siteHostOK(host string) bool {
	if host == "" || len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	for _, c := range host {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

// clearStaleSitePAC снимает сценарий резерва сайтов, оставшийся в Windows от
// аварийно завершённого запуска. Вызывается при каждом старте, в том числе
// при стороннем VPN, когда сам резерв не включается: иначе запись указывала бы
// на прокси, который сценарий уже не отдаёт.
func clearStaleSitePAC(settings pacSettings, listen string) bool {
	current, err := settings.Snapshot()
	if err != nil || !strings.HasPrefix(current.AutoConfigURL, "http://"+listen+"/proxy.pac") {
		return false
	}
	_ = settings.SetAutoConfigURL("")
	_ = settings.Notify()
	return true
}
