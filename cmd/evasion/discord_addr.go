package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/dnsshield"
	"github.com/fitting-1c/evasion/internal/hosts"
	"github.com/fitting-1c/evasion/internal/netbind"
)

// Подбор адреса Discord.
//
// Провайдер замораживает часть адресов Cloudflare после нескольких килобайт
// ответа независимо от имени узла: рукопожатие проходит, страница не доходит.
// Приёмы над ClientHello на это не влияют, зато один и тот же узел Discord
// обслуживают много адресов. Подбор скачивает страницу discord.com с каждого
// адреса-кандидата и ведёт клиента Discord (он идёт через локальный прокси)
// на адрес, с которого загрузка дошла целиком. Всё происходит на этом
// компьютере: внешний сервер не нужен.
const (
	discordAddrStartDelay = time.Second
	discordAddrRescan     = 10 * time.Minute
	// discordAddrFullRescan — как часто перебираются все адреса, пока адреса
	// в работе проходят проверку. Перебор качает страницу с десятков адресов,
	// а замороженные из них виснут: незачем делать это каждые 10 минут.
	discordAddrFullRescan = time.Hour
	// discordAddrConfirm — сколько адресов в работе перепроверяется между
	// полными переборами.
	discordAddrConfirm  = 3
	discordAddrRetry    = 45 * time.Second
	discordAddrMinGap   = 10 * time.Second
	discordAddrParallel = 12
	discordAddrVerify   = 4 * time.Second
	discordAddrRefusal  = 20 * time.Second
	// Общий срок на CONNECT: проверка нескольких адресов не должна
	// исчерпать тайм-аут клиента. Оставляем время на обычный маршрут.
	discordAddrConnect         = 10 * time.Second
	discordAddrFallbackReserve = 2 * time.Second
	// discordAddrPoolGrace — фора собственным адресам Discord перед тем, как
	// первым рабочим будет взят посторонний адрес той же сети.
	discordAddrPoolGrace = 2 * time.Second
	// discordAddrPriorGrace — фора адресу прошлого итога перед остальными.
	discordAddrPriorGrace = time.Second
	discordAddrBlockID    = "discord-addr"
	// discordAddrKeep — сколько запомненный адрес годится для следующего запуска.
	discordAddrKeep = 7 * 24 * time.Hour
)

// discordAddrFirstWait — сколько соединение клиента ждёт первого итога
// подбора, когда рабочий адрес ещё не известен (первый запуск, очищенное
// состояние). Без ожидания оно уходит на случайный адрес, а застрявшее на
// замороженном клиент повторяет нескоро и висит на «Checking for updates».
var discordAddrFirstWait = 8 * time.Second

// discordAddrPath — адреса, с которых загрузка дошла в прошлый раз: следующий
// запуск ведёт клиента на них сразу, не дожидаясь новой проверки.
var discordAddrPath = filepath.Join(defaultStateDir, "discord-addr.json")

type discordAddrSaved struct {
	Addrs []string `json:"addrs"`
	// Known — все собственные адреса Discord, какие отдавал DNS. Пока узлы
	// закреплены в hosts, DNS отдаёт только закреплённый адрес, и без этого
	// списка подбору было бы не из чего выбирать замену.
	Known []string `json:"known,omitempty"`
	// Pinned — узел → адрес, как они были закреплены в hosts.
	Pinned map[string]string `json:"pinned,omitempty"`
	At     time.Time         `json:"at"`
}

// discordAddrOwnHosts — узлы Discord за Cloudflare: их адреса проверяются
// первыми и только их соединения переводятся на подобранный адрес.
var discordAddrOwnHosts = []string{"discord.com", "gateway.discord.gg", "cdn.discordapp.com", "updates.discord.com", "media.discordapp.net", "discord.media"}

// discordAddrPoolHosts — посторонние узлы той же сети: их адреса пробуются,
// когда все собственные адреса Discord заморожены.
var discordAddrPoolHosts = []string{"www.cloudflare.com", "cdnjs.cloudflare.com", "speed.cloudflare.com", "one.one.one.one"}

// discordAddrPorts — порты HTTPS сети Cloudflare. Управляющее соединение
// голосового канала Discord открывает не только на 443, но и на остальных.
var discordAddrPorts = map[string]bool{"443": true, "2053": true, "2083": true, "2087": true, "2096": true, "8443": true}

type discordAddrPicker struct {
	base   netbind.DialContextFunc
	log    *slog.Logger
	lookup func(ctx context.Context, host string) ([]string, error)
	// probe скачивает страницу Discord через данный адрес.
	probe func(ctx context.Context, ip string) (string, bool)
	// serves проверяет TLS узла, а для gateway — обмен WebSocket.
	serves func(ctx context.Context, ip, host string) bool

	// onPick вызывается, когда набор рабочих адресов сменился: зависшие
	// соединения клиента пора оборвать, чтобы он переподключился.
	onPick func()
	// onEmpty вызывается, когда полный перебор не нашёл ни одного рабочего
	// прямого адреса (провайдер заморозил всю сеть Cloudflare).
	onEmpty func()
	// onFound вызывается, когда перебор подтвердил хотя бы один рабочий прямой
	// адрес: резерв WARP можно снять.
	onFound func()
	// warpActive сообщает, что Discord сейчас идёт через резерв WARP: тогда
	// перебор повторяется раз в discordAddrRescan, а не каждые 45 секунд.
	warpActive func() bool
	// pin закрепляет узлы за адресом в hosts (nil — не закреплять), чтобы на
	// рабочий адрес шли и программы мимо локального прокси; unpin снимает.
	pin   func(entries []hosts.Entry) error
	unpin func()
	// path — файл запомненных адресов; пустая строка — не запоминать.
	path string

	mu    sync.Mutex
	good  []string
	known []string
	// restored — good взят из файла и ещё не подтверждён проверкой: адрес,
	// работавший в прошлый раз, сегодня может быть заморожен.
	restored bool
	served   map[string]bool
	// refused — когда адрес последний раз не отдал сертификат узла. Отказ
	// помнится недолго: проверка могла сорваться сама, а не из-за адреса.
	refused map[string]time.Time
	warned  map[string]bool
	wake    chan struct{}
	// settled закрывается, когда известен первый итог: адрес подтверждён или
	// найден проверкой либо первая проверка закончилась без него.
	settled    chan struct{}
	settleOnce sync.Once
}

func (p *discordAddrPicker) settle() { p.settleOnce.Do(func() { close(p.settled) }) }

// awaitFirst придерживает соединение до первого итога подбора.
func (p *discordAddrPicker) awaitFirst(ctx context.Context) {
	timer := time.NewTimer(discordAddrFirstWait)
	defer timer.Stop()
	select {
	case <-p.settled:
	case <-timer.C:
	case <-ctx.Done():
	}
}

func newDiscordAddrPicker(base netbind.DialContextFunc, logger *slog.Logger) *discordAddrPicker {
	p := &discordAddrPicker{base: base, log: logger, served: make(map[string]bool), refused: make(map[string]time.Time), warned: make(map[string]bool), wake: make(chan struct{}, 1), settled: make(chan struct{})}
	p.lookup = func(ctx context.Context, host string) ([]string, error) {
		addrs, err := dnsshield.Default.LookupNetIP(ctx, "ip4", host)
		out := make([]string, 0, len(addrs))
		for _, addr := range addrs {
			out = append(out, addr.String())
		}
		return out, err
	}
	p.probe = func(ctx context.Context, ip string) (string, bool) {
		return discordDownloadCheck(ctx, selfProbeDial(pinnedDial(base, ip)))
	}
	p.serves = discordAddrServes(base, checkDiscordGatewayCandidate)
	return p
}

func checkDiscordGatewayCandidate(ctx context.Context, dial netbind.DialContextFunc) error {
	return discordGatewayExchange(ctx, selfProbeDial(dial))
}

func discordAddrServes(dial netbind.DialContextFunc, gatewayCheck func(context.Context, netbind.DialContextFunc) error) func(context.Context, string, string) bool {
	return func(ctx context.Context, ip, host string) bool {
		ctx, cancel := context.WithTimeout(ctx, discordAddrVerify)
		defer cancel()
		if strings.EqualFold(strings.TrimSuffix(host, "."), discordGatewayHost) {
			return gatewayCheck(ctx, pinnedDial(dial, ip)) == nil
		}
		raw, err := dial(ctx, "tcp4", net.JoinHostPort(ip, "443"))
		if err != nil {
			return false
		}
		defer raw.Close()
		return tls.Client(raw, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}).HandshakeContext(ctx) == nil
	}
}

func pinnedDial(base netbind.DialContextFunc, ip string) netbind.DialContextFunc {
	return func(ctx context.Context, _ string, addr string) (net.Conn, error) {
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		return base(ctx, "tcp4", net.JoinHostPort(ip, port))
	}
}

// discordAddrHost сообщает, что узел Discord стоит за Cloudflare и его можно
// вести через подобранный адрес. Сюда входят и узлы *.discord.media: по ним
// идёт управляющее соединение голосового канала (сам звук идёт по UDP на
// другие адреса). Узел пакетов обновления живёт в другой сети и не входит.
func discordAddrHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, zone := range []string{"discord.com", "discord.gg", "discord.media", "discordapp.net"} {
		if host == zone || strings.HasSuffix(host, "."+zone) {
			return true
		}
	}
	return host == "cdn.discordapp.com"
}

func (p *discordAddrPicker) candidates(ctx context.Context) (own, pool []string) {
	hosts := slices.Concat(discordAddrOwnHosts, discordAddrPoolHosts)
	results := make([][]string, len(hosts))
	var lookups sync.WaitGroup
	for i, host := range hosts {
		lookups.Go(func() {
			ips, _ := p.lookup(ctx, host)
			results[i] = slices.Clone(ips)
			sort.Strings(results[i])
		})
	}
	lookups.Wait()
	seen := map[string]bool{}
	collect := func(results [][]string) []string {
		var out []string
		for _, ips := range results {
			for _, ip := range ips {
				if !seen[ip] {
					seen[ip] = true
					out = append(out, ip)
				}
			}
		}
		return out
	}
	own = collect(results[:len(discordAddrOwnHosts)])
	p.mu.Lock()
	for _, ip := range p.known {
		if !seen[ip] {
			seen[ip] = true
			own = append(own, ip)
		}
	}
	p.known = append([]string(nil), own...)
	p.mu.Unlock()
	return own, collect(results[len(discordAddrOwnHosts):])
}

// test проверяет адреса параллельно и возвращает прошедшие в исходном порядке.
func (p *discordAddrPicker) test(ctx context.Context, ips []string, first func(ip string)) (good []string, report []string) {
	var once sync.Once
	results := make([]bool, len(ips))
	notes := make([]string, len(ips))
	slots := make(chan struct{}, discordAddrParallel)
	var wg sync.WaitGroup
	for i, ip := range ips {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-ctx.Done():
				return
			}
			notes[i], results[i] = p.probe(ctx, ip)
			if results[i] && first != nil {
				once.Do(func() { first(ip) })
			}
		}()
	}
	wg.Wait()
	for i, ip := range ips {
		verdict := "заморожен"
		if results[i] {
			verdict = "ok"
			good = append(good, ip)
		}
		report = append(report, ip+" "+verdict)
	}
	return good, report
}

// adopt делает набор адресов действующим: клиент идёт на них через прокси,
// узлы закрепляются в hosts, зависшие соединения обрываются.
func (p *discordAddrPicker) adopt(ctx context.Context, good []string, save bool) bool {
	p.mu.Lock()
	prev := p.good
	changed := strings.Join(prev, ",") != strings.Join(good, ",")
	repin := p.restored
	// Соединения на адресах, оставшихся рабочими, обрывать незачем: рвутся
	// только те, чей адрес выпал из набора.
	drop := changed && (len(prev) == 0 || repin || discordAddrLost(p.served, prev, good))
	p.good, p.restored = good, false
	if changed {
		kept := make(map[string]bool, len(p.served))
		for key, ok := range p.served {
			if ip, _, _ := strings.Cut(key, "|"); slices.Contains(good, ip) {
				kept[key] = ok
			}
		}
		p.served = kept
	}
	p.mu.Unlock()
	if len(good) > 0 {
		p.settle()
	}
	if !changed && !repin {
		if save && p.path != "" && len(good) > 0 {
			data, err := os.ReadFile(p.path)
			var saved discordAddrSaved
			if err == nil && json.Unmarshal(data, &saved) == nil && slices.Equal(saved.Addrs, good) {
				known := p.knownAddresses()
				if !slices.Equal(saved.Known, known) {
					saved.Known = known
					p.saveAddresses(saved)
				}
			}
		}
		return false
	}
	var entries []hosts.Entry
	if p.pin != nil {
		for _, host := range discordAddrOwnHosts {
			for _, ip := range good {
				if p.servesCached(ctx, ip, host) {
					entries = append(entries, hosts.Entry{IP: ip, Host: host})
					break
				}
			}
		}
		if len(entries) == 0 {
			p.unpin()
		} else if err := p.pin(entries); err != nil && p.log != nil {
			p.log.Warn("подбор адреса Discord: hosts закрыт для записи, адрес действует только для клиента Discord", "err", err)
		}
	}
	if save && p.path != "" && len(good) > 0 {
		pinned := make(map[string]string, len(entries))
		for _, e := range entries {
			pinned[e.Host] = e.IP
		}
		p.saveAddresses(discordAddrSaved{Addrs: good, Known: p.knownAddresses(), Pinned: pinned, At: time.Now().UTC()})
	}
	if drop && p.onPick != nil {
		p.onPick()
	}
	return changed
}

func (p *discordAddrPicker) knownAddresses() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.known)
}

func (p *discordAddrPicker) saveAddresses(saved discordAddrSaved) {
	if data, err := json.Marshal(saved); err == nil {
		_ = os.WriteFile(p.path, data, 0o644)
	}
}

// discordAddrLost сообщает, что из набора выпал адрес, на котором сидят
// соединения клиента. Пока клиент ни разу не подключался, судить не по чему:
// выпадение любого прежнего адреса считается потерей.
func discordAddrLost(served map[string]bool, prev, good []string) bool {
	used := false
	for key, ok := range served {
		if !ok {
			continue
		}
		used = true
		if ip, _, _ := strings.Cut(key, "|"); !slices.Contains(good, ip) {
			return true
		}
	}
	if used {
		return false
	}
	for _, ip := range prev {
		if !slices.Contains(good, ip) {
			return true
		}
	}
	return false
}

// confirm перепроверяет только адреса в работе. Пока они отдают загрузку,
// полный перебор не нужен; выпавшие убираются из набора. false — ни один не
// прошёл (или подтверждать нечего), нужен полный перебор.
func (p *discordAddrPicker) confirm(ctx context.Context) bool {
	p.mu.Lock()
	good := append([]string(nil), p.good...)
	restored := p.restored
	p.mu.Unlock()
	if len(good) == 0 || restored {
		return false
	}
	check := good[:min(len(good), discordAddrConfirm)]
	passed, report := p.test(ctx, check, nil)
	if ctx.Err() != nil || len(passed) == 0 {
		return false
	}
	if len(passed) < len(check) {
		p.adopt(ctx, passed, true)
	}
	if p.log != nil {
		p.log.Info("подбор адреса Discord: адреса в работе подтверждены, полный перебор не нужен", "адреса", strings.Join(report, ", "))
	}
	return true
}

// discordAddrWithout убирает из списка адреса прошлого итога: они
// проверяются отдельно и первыми.
func discordAddrWithout(list, prior []string) []string {
	var out []string
	for _, ip := range list {
		if !slices.Contains(prior, ip) {
			out = append(out, ip)
		}
	}
	return out
}

func (p *discordAddrPicker) servesCached(ctx context.Context, ip, host string) bool {
	key := ip + "|" + strings.ToLower(host)
	p.mu.Lock()
	ok := p.served[key]
	recent := time.Since(p.refused[key]) < discordAddrRefusal
	p.mu.Unlock()
	if ok || recent {
		return ok
	}
	ok = p.serves(ctx, ip, host)
	if ctx.Err() == nil {
		p.mu.Lock()
		if len(p.refused) >= 1024 {
			for k, at := range p.refused {
				if time.Since(at) >= discordAddrRefusal {
					delete(p.refused, k)
				}
			}
		}
		if ok {
			if len(p.served) >= 4096 {
				p.served = make(map[string]bool)
			}
			p.served[key] = true
			delete(p.refused, key)
		} else if len(p.refused) < 1024 {
			p.refused[key] = time.Now()
		}
		p.mu.Unlock()
	}
	return ok
}

// restore берёт адреса прошлого запуска. Они проверяются первыми; до итога
// проверки соединения клиента ждут (awaitFirst): адрес прошлого запуска
// сегодня может быть заморожен, а застрявшее соединение клиент повторяет нескоро.
func (p *discordAddrPicker) restore() {
	p.restoreFrom(p.path)
}

func (p *discordAddrPicker) restoreFrom(path string) {
	if path == "" {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var saved discordAddrSaved
	if json.Unmarshal(data, &saved) != nil || len(saved.Addrs) == 0 || time.Since(saved.At) > discordAddrKeep {
		return
	}
	for _, ip := range append(append([]string(nil), saved.Addrs...), saved.Known...) {
		if !discordAddrPublic(ip) {
			return
		}
	}
	p.mu.Lock()
	p.good, p.known, p.restored = saved.Addrs, saved.Known, true
	p.mu.Unlock()
	// Закрепление в hosts возвращается сразу: обновлятор Discord идёт мимо
	// локального прокси и берёт адрес оттуда.
	if p.pin != nil {
		var entries []hosts.Entry
		for _, host := range discordAddrOwnHosts {
			ip := saved.Pinned[host]
			if discordAddrPublic(ip) {
				entries = append(entries, hosts.Entry{IP: ip, Host: host})
			}
		}
		if len(entries) > 0 {
			_ = p.pin(entries)
		}
	}
	if p.log != nil {
		p.log.Info("подбор адреса Discord: взяты адреса прошлого запуска, проверка идёт", "адреса", strings.Join(saved.Addrs, ", "))
	}
}

// discordAddrPublic отсекает из файла состояния всё, кроме внешних адресов
// IPv4: запись в hosts не должна увести узел на локальный адрес.
func discordAddrPublic(ip string) bool {
	addr := net.ParseIP(ip)
	return addr != nil && addr.To4() != nil && addr.IsGlobalUnicast() && !addr.IsPrivate()
}

func (p *discordAddrPicker) scan(ctx context.Context) bool {
	p.mu.Lock()
	prior := append([]string(nil), p.good...)
	had := len(prior) > 0 && !p.restored
	p.mu.Unlock()
	// Первый же прошедший адрес идёт в дело сразу: замороженные соседи
	// отвечают только по таймауту, ждать их клиенту незачем.
	var pickMu sync.Mutex
	picked := had
	early := func(ip string) {
		pickMu.Lock()
		defer pickMu.Unlock()
		if picked || ctx.Err() != nil {
			return
		}
		picked = true
		p.adopt(ctx, []string{ip}, true)
		if p.log != nil {
			p.log.Info("подбор адреса Discord: найден рабочий адрес, клиент переведён на него", "адрес", ip)
		}
	}
	// after откладывает выбор адреса до итога более желанной группы, но не
	// дольше форы: замороженные адреса отвечают только по таймауту.
	after := func(done <-chan struct{}, grace time.Duration) func(string) {
		return func(ip string) {
			timer := time.NewTimer(grace)
			defer timer.Stop()
			select {
			case <-done:
			case <-timer.C:
			case <-ctx.Done():
				return
			}
			early(ip)
		}
	}
	// Группы проверяются одновременно. Адрес прошлого итога берётся первым,
	// за ним собственные адреса Discord, последними посторонние той же сети.
	priorDone, ownDone, poolDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var own, ownGood, ownReport, poolGood, poolReport []string
	go func() {
		var pool []string
		own, pool = p.candidates(ctx)
		own, pool = discordAddrWithout(own, prior), discordAddrWithout(pool, prior)
		go func() {
			defer close(ownDone)
			ownGood, ownReport = p.test(ctx, own, after(priorDone, discordAddrPriorGrace))
		}()
		poolGood, poolReport = p.test(ctx, pool, after(ownDone, discordAddrPoolGrace))
		close(poolDone)
	}()
	good, report := p.test(ctx, prior, early)
	close(priorDone)
	<-ownDone
	<-poolDone
	// Порядок прежний: адреса прошлого итога остаются первыми, клиент с них
	// не уходит.
	good = append(good, ownGood...)
	report = append(report, ownReport...)
	source := "собственные адреса Discord"
	report = append(report, poolReport...)
	if len(good) == 0 {
		good, source = poolGood, "другие адреса той же сети"
	}
	if ctx.Err() != nil {
		return false
	}
	p.adopt(ctx, good, true)
	p.settle()
	if len(good) == 0 {
		if p.path != "" {
			_ = os.Remove(p.path)
		}
		if p.onEmpty != nil {
			p.onEmpty()
		}
	} else if p.onFound != nil {
		p.onFound()
	}
	if p.log == nil {
		return len(good) > 0
	}
	switch {
	case len(good) == 0:
		p.log.Warn("подбор адреса Discord: загрузка не дошла ни с одного адреса", "адреса", strings.Join(report, ", "))
	case len(good) == len(prior)+len(own) && source == "собственные адреса Discord":
		p.log.Info("подбор адреса Discord: все адреса отдают загрузку", "адреса", strings.Join(report, ", "))
	default:
		p.log.Info("подбор адреса Discord: клиент переведён на адреса, с которых загрузка доходит",
			"источник", source, "выбраны", strings.Join(good, ", "), "адреса", strings.Join(report, ", "))
	}
	return len(good) > 0
}

func (p *discordAddrPicker) run(ctx context.Context) {
	defer p.settle()
	if p.unpin != nil {
		defer p.unpin()
	}
	if !sleepContext(ctx, discordAddrStartDelay) {
		return
	}
	var fullAt time.Time
	for {
		started := time.Now()
		pause := discordAddrRetry
		ok := !fullAt.IsZero() && time.Since(fullAt) < discordAddrFullRescan && p.confirm(ctx)
		if !ok && ctx.Err() == nil {
			ok = p.scan(ctx)
			fullAt = time.Now()
		}
		if ok || (p.warpActive != nil && p.warpActive()) {
			pause = discordAddrRescan
		}
		timer := time.NewTimer(pause)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		case <-p.wake:
			timer.Stop()
			if gap := discordAddrMinGap - time.Since(started); gap > 0 && !sleepContext(ctx, gap) {
				return
			}
		}
	}
}

// recheck просит перепроверить адреса: соединение клиента зависло.
func (p *discordAddrPicker) recheck() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// dial ведёт узлы Discord за Cloudflare на подобранный адрес, если тот прошёл
// проверку узла; всё остальное и любой отказ идут обычным путём.
func (p *discordAddrPicker) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || !discordAddrPorts[port] || !discordAddrHost(host) || net.ParseIP(host) != nil {
		return p.base(ctx, network, addr)
	}
	dialCtx, cancelDial := context.WithTimeout(ctx, discordAddrConnect)
	defer cancelDial()
	deadline, _ := dialCtx.Deadline()
	pickCtx, cancelPick := context.WithDeadline(dialCtx, deadline.Add(-discordAddrFallbackReserve))
	defer cancelPick()
	p.awaitFirst(pickCtx)
	p.mu.Lock()
	good := append([]string(nil), p.good...)
	p.mu.Unlock()
	for _, ip := range good {
		if pickCtx.Err() != nil {
			break
		}
		if !p.servesCached(pickCtx, ip, host) || pickCtx.Err() != nil {
			continue
		}
		if conn, err := p.base(pickCtx, "tcp4", net.JoinHostPort(ip, port)); err == nil {
			return conn, nil
		}
	}
	if err := dialCtx.Err(); err != nil {
		return nil, err
	}
	if len(good) != 0 && p.log != nil {
		p.mu.Lock()
		first := !p.warned[addr] && len(p.warned) < 256
		if first {
			p.warned[addr] = true
		}
		p.mu.Unlock()
		if first {
			p.log.Warn("подбор адреса Discord: не удалось подключиться через подобранные адреса, соединение идёт напрямую", "узел", addr)
		}
	}
	return p.base(dialCtx, network, addr)
}

func pinDiscordAddrBlock(entries []hosts.Entry) error {
	domains := make([]string, 0, len(entries))
	for _, e := range entries {
		domains = append(domains, e.Host)
	}
	err := editHostsBlock(func(h *hosts.Hosts) (bool, error) {
		return h.ApplyFirst(hosts.ManagedBlock{
			ID:      discordAddrBlockID,
			Comment: []string{"Discord: адрес, с которого загрузка доходит. Снимается при остановке обхода."},
			Entries: entries,
		})
	})
	if err == nil {
		_ = recordHostsBlockApplied(discordAddrBlockID, domains)
	}
	return err
}

func unpinDiscordAddrBlock() {
	if editHostsBlock(func(h *hosts.Hosts) (bool, error) { return h.Remove(discordAddrBlockID), nil }) == nil {
		_ = removeHostsBlockRecord(discordAddrBlockID)
	}
}
