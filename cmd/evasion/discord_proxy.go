package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/dnsshield"
	"github.com/fitting-1c/evasion/internal/discordproxy"
	"github.com/fitting-1c/evasion/internal/gamefilter"
	"github.com/fitting-1c/evasion/internal/netbind"
	"github.com/fitting-1c/evasion/internal/windivert"
)

const defaultDiscordTunnelListen = "127.0.0.1:17657"

// discordDirectProxy — loopback CONNECT-прокси Discord: при стороннем VPN
// новые соединения идут через физический адаптер под обходом, VPN — резерв.
type discordDirectProxy struct {
	Listen string
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
}

func startDiscordDirectProxy(parent context.Context, route netbind.Route, listen string, logger *slog.Logger, onDirectFailure func(string), trace *discordPacketTrace) (*discordDirectProxy, error) {
	ln, err := net.Listen("tcp4", listen)
	if err != nil {
		return nil, fmt.Errorf("не удалось открыть локальный прокси Discord: %w", err)
	}
	ctx, cancel := context.WithCancel(parent)
	p := &discordDirectProxy{Listen: ln.Addr().String(), cancel: cancel, done: make(chan struct{})}
	discordVPNFallback.Store(false)
	dials := newDiscordTunnelDials(route, netbind.Dialer)
	var picker *discordAddrPicker
	if route.Tunnel && route.Physical.Index != 0 {
		dials, picker = newDiscordTunnelPicker(dials, discordAddrPath, logger)
	}
	server := newDiscordDirectServer(discordTunnelDials{direct: traceDiscordDial(trace, dials.direct), vpn: dials.vpn}, logger)
	pickerDone := make(chan struct{})
	go func() {
		defer close(pickerDone)
		if picker != nil {
			picker.run(ctx)
		}
	}()
	healthDone := make(chan struct{})
	go func() {
		defer close(healthDone)
		if route.Tunnel {
			watchDiscordTunnelHealth(ctx, dials, logger, onDirectFailure)
		}
	}()
	if route.Tunnel {
		startDiscordSelfCheck(ctx, dials, logger)
	}
	voice := newVoiceRouter(route.Physical, logger)
	voice.Preload()
	stopVoice := startVoiceObserver(ctx, route, voice, func() int {
		return server.Drop(isDiscordVoiceHost)
	}, logger)
	go func() {
		_ = server.Serve(ctx, ln)
		cancel()
		<-healthDone
		<-pickerDone
		discordVPNFallback.Store(false)
		stopVoice()
		voice.Close()
		close(p.done)
	}()
	return p, nil
}

type discordTunnelDials struct {
	vpn, direct netbind.DialContextFunc
}

func newDiscordTunnelPicker(dials discordTunnelDials, savedPath string, logger *slog.Logger) (discordTunnelDials, *discordAddrPicker) {
	picker := newDiscordAddrPicker(dials.direct, logger)
	picker.serves = discordAddrServes(selfProbeDial(dials.direct), discordGatewayExchange)
	picker.restoreFrom(savedPath)
	dials.direct = picker.dial
	return dials, picker
}

func newDiscordTunnelDials(route netbind.Route, bind func(uint32) netbind.DialContextFunc) discordTunnelDials {
	unbound := (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	dials := discordTunnelDials{vpn: unbound, direct: discordBoundDial(bind(route.Physical.Index), unbound)}
	if route.Default.Index != 0 {
		dials.vpn = discordBoundDial(bind(route.Default.Index), unbound)
	}
	return dials
}

func discordBoundDial(boundIPv4, unbound netbind.DialContextFunc) netbind.DialContextFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if network == "tcp6" {
			return unbound(ctx, network, address)
		}
		conn, err := boundIPv4(ctx, network, address)
		if err == nil || network != "tcp" || ctx.Err() != nil {
			return conn, err
		}
		// A destination without an IPv4 address can still use the system's IPv6 route.
		var addrErr *net.AddrError
		var dnsErr *net.DNSError
		if errors.As(err, &addrErr) || (errors.As(err, &dnsErr) && dnsErr.IsNotFound) {
			return unbound(ctx, "tcp6", address)
		}
		return nil, err
	}
}

func newDiscordDirectServer(dials discordTunnelDials, logger *slog.Logger) *discordproxy.Server {
	return &discordproxy.Server{
		Dial:        discordproxy.DialContextFunc(dials.direct),
		Passthrough: discordproxy.DialContextFunc(dials.vpn),
		// Сигнальные соединения голосовых серверов остаются в VPN всегда:
		// проверка прямого пути их не покрывает, а на прямом пути провайдер
		// душит их после рукопожатия — клиент виснет на аутентификации.
		Reroute:   func(host string) bool { return isDiscordVoiceHost(host) || discordVPNFallback.Load() },
		Logger:    logger,
		StatsFile: discordProxyStatsPath,
	}
}

// startDiscordWatchProxy — тот же loopback-прокси для сети без стороннего VPN.
// Маршрут он не меняет: соединения идут обычным путём под десинк. Нужен он,
// чтобы журнал показывал, на каком узле застрял клиент, и чтобы соединение без
// ответа обрывалось сразу — клиент повторяет его уже со следующей стратегией.
func startDiscordWatchProxy(parent context.Context, listen string, logger *slog.Logger, foreign *discordForeignProxy, reserve *metaReserve, trace *discordPacketTrace) (*discordDirectProxy, error) {
	ln, err := net.Listen("tcp4", listen)
	if err != nil {
		return nil, fmt.Errorf("не удалось открыть локальный прокси Discord: %w", err)
	}
	ctx, cancel := context.WithCancel(parent)
	p := &discordDirectProxy{Listen: ln.Addr().String(), cancel: cancel, done: make(chan struct{})}
	dial := discordproxy.DialContextFunc((&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext)
	shielded := dnsshield.Default.Dial(dnsshield.DialFunc(dial))
	picker := newDiscordAddrPicker(netbind.DialContextFunc(shielded), logger)
	picker.path, picker.pin, picker.unpin = discordAddrPath, pinDiscordAddrBlock, unpinDiscordAddrBlock
	var server *discordproxy.Server
	picker.onPick = func() { server.Drop(discordAddrHost) }
	if reserve != nil {
		picker.onEmpty = func() { reserve.SetDiscord(true) }
		picker.onFound = func() { reserve.SetDiscord(false) }
		picker.warpActive = reserve.DiscordOn
	}
	split := newHelloSplit(logger)
	server = newDiscordWatchServer(foreign, reserve, picker, dial, split, logger, trace)
	if reserve != nil {
		reserve.ObserveDiscordReady(func() { server.Drop(discordproxy.AllowedHost) })
	}
	reconnectVoice := func() { server.Drop(isDiscordVoiceHost) }
	voiceReconnect.Store(&reconnectVoice)
	context.AfterFunc(ctx, func() { voiceReconnect.CompareAndSwap(&reconnectVoice, nil) })
	picker.restore()
	pickerDone := make(chan struct{})
	go func() { picker.run(ctx); close(pickerDone) }()
	go func() {
		_ = server.Serve(ctx, ln)
		<-pickerDone
		close(p.done)
	}()
	return p, nil
}

func isBypassedDiscordConn(c net.Conn) bool {
	return isForeignDiscordConn(c) || isWARPDiscordConn(c)
}

func newDiscordWatchServer(foreign *discordForeignProxy, reserve *metaReserve, picker *discordAddrPicker, passthrough discordproxy.DialContextFunc, split *helloSplit, logger *slog.Logger, trace *discordPacketTrace) *discordproxy.Server {
	direct := traceDiscordDial(trace, discordproxy.DialContextFunc(picker.dial))
	if reserve != nil {
		direct = reserve.dialDiscord(direct)
	}
	return &discordproxy.Server{
		Dial:        foreign.dial(direct),
		Passthrough: foreign.dial(traceDiscordDial(trace, passthrough)),
		NoReply:     discordNoReply,
		Logger:      logger,
		StatsFile:   discordProxyStatsPath,
		SplitHello:  split.enabled,
		SkipHooks:   isBypassedDiscordConn,
		OnStall: func(host string) {
			split.stalled(host)
			if discordAddrHost(host) {
				picker.recheck()
			}
		},
	}
}

// discordProxyStatsPath — сводка соединений клиента Discord для отчёта об ошибке.
var discordProxyStatsPath = filepath.Join(defaultStateDir, "discord-proxy.json")

// discordNoReply — сколько ждать первого байта ответа узла Discord. Рукопожатие
// у живого соединения укладывается в сотни миллисекунд.
const discordNoReply = 5 * time.Second

func (p *discordDirectProxy) Close() {
	p.once.Do(func() {
		p.cancel()
		<-p.done
	})
}

// detectBypassRoute ищет сторонний VPN на маршруте по умолчанию и выводит его
// интерфейс из-под перехвата: внутри туннеля десинк бесполезен и вреден.
func detectBypassRoute(logger *slog.Logger) netbind.Route {
	route, err := netbind.Detect()
	if err != nil {
		logger.Warn("маршрут по умолчанию не определён, VPN не распознаётся", "err", err)
		return netbind.Route{}
	}
	if !route.Tunnel {
		return route
	}
	windivert.SetExcludedInterface(route.Default.Index)
	logger.Warn("обнаружен сторонний VPN: его интерфейс исключён из обхода",
		"vpn", route.Default.Name, "адаптер", route.Physical.Name)
	return route
}

// proxyVPN — сторонний VPN без туннеля: прокси в настройках Windows или, если
// его там нет, запущенная программа VPN с собственным локальным портом.
type proxyVPN struct{ proxy, client, manual string }

func currentProxyVPN() proxyVPN {
	if settings, err := (windowsPACSettings{}).Snapshot(); err == nil {
		if proxy := foreignProxy(settings); proxy != "" {
			v := proxyVPN{proxy: proxy}
			if settings.ProxyEnable != 0 {
				v.manual = strings.TrimSpace(settings.ProxyServer)
			}
			return v
		}
	}
	if clients := gamefilter.SystemImages(vpnClientImages...); len(clients) > 0 {
		return proxyVPN{client: filepath.Base(clients[0])}
	}
	return proxyVPN{}
}

func logProxyVPN(logger *slog.Logger, v proxyVPN, adapter string) {
	switch {
	case v.proxy != "":
		logger.Warn("маршрут по умолчанию: VPN-туннеля нет, в Windows включён сторонний прокси", "по_умолчанию", adapter)
	case v.client != "":
		logger.Warn("маршрут по умолчанию: VPN-туннеля нет, запущен VPN-клиент", "клиент", v.client, "по_умолчанию", adapter)
	default:
		logger.Info("маршрут по умолчанию: стороннего VPN нет", "по_умолчанию", adapter)
	}
}

// watchProxyVPN пишет в журнал, когда VPN в режиме прокси включили или
// выключили при работающем обходе. Смена подтверждается второй проверкой:
// клиент меняет настройки в несколько шагов.
func watchProxyVPN(ctx context.Context, current proxyVPN, detect func() proxyVPN, interval time.Duration, changed func(proxyVPN)) {
	var candidate proxyVPN
	streak := 0
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		now := detect()
		switch {
		case now == current:
			streak = 0
		case streak > 0 && now == candidate:
			current, streak = now, 0
			changed(now)
		default:
			candidate, streak = now, 1
		}
	}
}

// vpnClientImages — программы VPN, работающие через локальный прокси без туннеля.
var vpnClientImages = []string{"Happ.exe", "v2rayN.exe", "nekoray.exe", "nekobox.exe", "Hiddify.exe", "xray.exe", "sing-box.exe", "mihomo.exe"}

// foreignProxy возвращает сторонний прокси из настроек Windows (адрес или
// сценарий) или пустую строку. Собственные сценарии Evasion не считаются.
func foreignProxy(s internetSettings) string {
	if s.ProxyEnable != 0 && s.ProxyServer != "" {
		return s.ProxyServer
	}
	if s.AutoConfigURL != "" && !(strings.HasPrefix(s.AutoConfigURL, "http://127.0.0.1:") && strings.Contains(s.AutoConfigURL, "/proxy.pac")) {
		return s.AutoConfigURL
	}
	return ""
}

// discordSelfCheckHosts — узлы, без которых клиент Discord не проходит запуск.
var discordSelfCheckHosts = []string{"updates.discord.com", "discord.com", "gateway.discord.gg", "cdn.discordapp.com"}

// startDiscordSelfCheck через несколько секунд после старта перехвата сам
// проверяет TCP и TLS до узлов Discord и пишет итог в журнал: по маршруту по
// умолчанию и, если он занят VPN, отдельно через физический адаптер. Журнал
// тогда сам отвечает, где рвётся соединение, без ручных команд.
func startDiscordSelfCheck(ctx context.Context, dials discordTunnelDials, logger *slog.Logger) {
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
		paths := []struct {
			name string
			dial netbind.DialContextFunc
		}{{"по умолчанию", (&net.Dialer{}).DialContext}}
		if dials.direct != nil {
			paths[0].name, paths[0].dial = "мимо VPN", selfProbeDial(dials.direct)
			paths = append(paths, struct {
				name string
				dial netbind.DialContextFunc
			}{"через VPN", selfProbeDial(dials.vpn)})
		}
		for _, path := range paths {
			result := "ok: Hello, пинг и ответ на вход получены"
			if err := discordGatewayExchange(ctx, path.dial); err != nil {
				result = "СОРВАН: " + err.Error()
			}
			logger.Info("самопроверка Discord: обмен с gateway", "маршрут", path.name, "итог", result)
			for _, host := range discordSelfCheckHosts {
				logger.Info("самопроверка Discord", "узел", host, "маршрут", path.name, "итог", discordSelfCheck(ctx, path.dial, host))
			}
			download, downloaded := discordDownloadCheck(ctx, path.dial)
			logger.Info("самопроверка Discord: большая загрузка", "маршрут", path.name, "итог", download)
			// Подбор стратегии по срывам уместен только там, где проверка идёт
			// под обходом; через VPN срыв к стратегиям отношения не имеет.
			if !downloaded {
				logger.Warn("самопроверка Discord: контроль сети Cloudflare", "маршрут", path.name, "итог", discordControlCheck(ctx, path.dial))
			}
			discordUpdateSelfCheck(ctx, path.name, path.dial, logger)
		}
	}()
}

type discordTunnelHealth struct {
	onDirectFailure func(string)
	checked         bool
	recoveryHost    string
	vpn             discordVPNFallbackGate
	directFails     int
	directPasses    int
}

func (h *discordTunnelHealth) check(ctx context.Context, direct, viaVPN netbind.DialContextFunc,
	gateway func(context.Context, netbind.DialContextFunc) error,
	download func(context.Context, netbind.DialContextFunc) (string, bool),
	update func(context.Context, netbind.DialContextFunc) (string, string, bool),
) (useVPN bool, directErr, vpnErr error) {
	probe := func(ctx context.Context, dial netbind.DialContextFunc) (string, error) {
		if err := gateway(ctx, dial); err != nil {
			return discordGatewayHost, fmt.Errorf("обмен с gateway: %w", err)
		}
		if result, ok := download(ctx, dial); !ok {
			return "discord.com", fmt.Errorf("загрузка: %s", result)
		}
		if result, host, ok := update(ctx, dial); !ok {
			return host, fmt.Errorf("обновление (%s): %s", host, result)
		}
		return "", nil
	}
	onVPN := h.vpn.passes >= 2
	startup := !h.checked
	h.checked = true
	var startupVPN chan error
	if startup {
		probeCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		startupVPN = make(chan error, 1)
		go func() {
			_, err := probe(probeCtx, viaVPN)
			startupVPN <- err
		}()
	}
	host, directErr := probe(ctx, direct)
	if h.onDirectFailure != nil {
		if startup && directErr != nil && ctx.Err() == nil {
			h.onDirectFailure(host)
		}
		defer func() {
			if !useVPN && vpnErr == nil {
				h.recoveryHost = ""
			} else if !startup && directErr != nil && host != h.recoveryHost && ctx.Err() == nil {
				h.recoveryHost = host
				h.onDirectFailure(host)
			}
		}()
	}
	if directErr == nil {
		h.directFails = 0
		if onVPN {
			h.directPasses++
			if h.directPasses < 2 {
				return true, nil, nil
			}
		}
	} else {
		h.directFails++
		h.directPasses = 0
	}
	if startup && directErr != nil {
		select {
		case vpnErr = <-startupVPN:
		case <-ctx.Done():
			return false, directErr, nil
		}
		if vpnErr == nil && ctx.Err() == nil {
			h.vpn.passes = 2
			return true, directErr, nil
		}
		return false, directErr, vpnErr
	}
	if directErr == nil || (!onVPN && h.directFails < 2) {
		h.directPasses = 0
		h.vpn = discordVPNFallbackGate{}
		return false, directErr, nil
	}
	if ctx.Err() != nil {
		return false, directErr, nil
	}
	_, vpnErr = probe(ctx, viaVPN)
	useVPN, _ = h.vpn.observe(vpnErr == nil)
	return useVPN, directErr, vpnErr
}

func watchDiscordTunnelHealth(ctx context.Context, dials discordTunnelDials, logger *slog.Logger, onDirectFailure func(string)) {
	health := discordTunnelHealth{onDirectFailure: onDirectFailure}
	bothDown := false
	direct, vpn := selfProbeDial(dials.direct), selfProbeDial(dials.vpn)
	for ctx.Err() == nil {
		useVPN, directErr, vpnErr := health.check(ctx, direct, vpn, discordGatewayExchange, discordDownloadCheck, discordUpdateCheckAttempt)
		if ctx.Err() != nil {
			return
		}
		directFails := health.directFails
		was := discordVPNFallback.Swap(useVPN)
		switch {
		case useVPN && !was:
			logger.Warn("Discord: прямой путь не прошёл проверку, VPN прошёл обмен, загрузку и обновление — новые соединения идут через VPN", "напрямую", directErr)
		case !useVPN && was && directFails == 0:
			logger.Info("Discord: прямой путь снова отвечает, новые соединения идут мимо VPN")
		case !useVPN && was:
			logger.Warn("Discord: резервный VPN перестал работать, новые соединения идут напрямую", "vpn", vpnErr)
		}
		down := vpnErr != nil
		if down && !bothDown {
			logger.Warn("Discord: ни прямой путь, ни VPN не прошли проверку запуска", "vpn", vpnErr, "напрямую", directErr)
		}
		bothDown = down
		wait := 2 * time.Minute
		switch {
		case useVPN && health.directPasses == 1:
			wait = 5 * time.Second
		case directFails == 1:
			wait = 10 * time.Second
		case directFails >= 2 && vpnErr == nil && !useVPN:
			wait = 5 * time.Second
		case directFails >= 2:
			wait = 30 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

var discordAssetRef = regexp.MustCompile(`/assets/[A-Za-z0-9._-]+\.js`)

// discordDownloadCheck качает страницу клиента и её самый первый скрипт.
// Рукопожатие проходит и там, где DPI замораживает соединение после первых
// килобайт ответа, поэтому считаем полученные байты, а не только соединение.
func discordDownloadCheck(ctx context.Context, dial netbind.DialContextFunc) (string, bool) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	transport := &http.Transport{Proxy: nil, DialContext: dial, ForceAttemptHTTP2: true, DisableCompression: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	return discordDownloadApp(func(url string) ([]byte, int64, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, 0, err
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36")
		resp, err := client.Do(req)
		if err != nil {
			return nil, 0, err
		}
		defer resp.Body.Close()
		head, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		rest, restErr := io.Copy(io.Discard, io.LimitReader(resp.Body, 8*1024*1024))
		if err == nil {
			err = restErr
		}
		// Чужой адрес той же сети может принять соединение и ответить отказом
		// (HTTP 403): такой ответ — не загрузка.
		if err == nil && resp.StatusCode != http.StatusOK {
			err = fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return head, int64(len(head)) + rest, err
	})
}

func discordDownloadApp(fetch func(string) ([]byte, int64, error)) (string, bool) {
	start := time.Now()
	page, pageBytes, err := fetch("https://discord.com/app")
	if err != nil {
		return fmt.Sprintf("страница оборвана на %d байт за %d мс: %v", pageBytes, time.Since(start).Milliseconds(), err), false
	}
	asset := discordAssetRef.Find(page)
	if asset == nil {
		return fmt.Sprintf("страница ok (%d байт), скрипт в ней не найден", pageBytes), true
	}
	start = time.Now()
	_, assetBytes, err := fetch("https://discord.com" + string(asset))
	if err != nil {
		return fmt.Sprintf("страница ok (%d байт); скрипт ОБОРВАН на %d байт за %d мс: %v", pageBytes, assetBytes, time.Since(start).Milliseconds(), err), false
	}
	return fmt.Sprintf("страница ok (%d байт); скрипт ok (%d байт за %d мс)", pageBytes, assetBytes, time.Since(start).Milliseconds()), true
}

const (
	discordControlHost  = "speed.cloudflare.com"
	discordControlBytes = 128 << 10
)

// discordControlFetch качает discordControlBytes с контрольного узла
// Cloudflare. addrHost — чей адрес набирается: сам контрольный узел или узел
// Discord (то же имя, но адрес Discord). Возвращает число полученных байт тела.
func discordControlFetch(ctx context.Context, dial netbind.DialContextFunc, addrHost string) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	transport := &http.Transport{
		Proxy:              nil,
		DisableCompression: true,
		DisableKeepAlives:  true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dial(ctx, "tcp4", net.JoinHostPort(addrHost, "443"))
		},
	}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://"+discordControlHost+"/__down?bytes="+strconv.Itoa(discordControlBytes), nil)
	if err != nil {
		return 0, err
	}
	resp, err := (&http.Client{Transport: transport}).Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, discordControlBytes))
	if err == nil && resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return n, err
}

// discordControlFrozen — загрузка не дошла по тайм-ауту: данные перестали
// идти. Отказ сервера (чужое имя на адресе, код HTTP) заморозкой не считается.
func discordControlFrozen(n int64, err error) bool {
	if err == nil || n >= discordControlBytes {
		return false
	}
	var netErr net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &netErr) && netErr.Timeout()
}

// discordControlVerdict объясняет, что именно режет провайдер, по двум
// загрузкам: с постороннего узла Cloudflare и с адреса Discord под посторонним
// именем. Имён Discord в них нет, поэтому они показывают сеть как есть.
func discordControlVerdict(siteBytes int64, siteErr error, addrBytes int64, addrErr error) string {
	part := func(n int64, err error) string {
		switch {
		case err == nil:
			return fmt.Sprintf("ok (%d байт)", n)
		case discordControlFrozen(n, err):
			return fmt.Sprintf("заморожено на %d байт", n)
		}
		return fmt.Sprintf("сервер ответил отказом (%v)", err)
	}
	siteFrozen, addrFrozen := discordControlFrozen(siteBytes, siteErr), discordControlFrozen(addrBytes, addrErr)
	verdict := "по адресу провайдер не режет: Discord он узнаёт по имени узла, помогает только подбор стратегии"
	switch {
	case addrFrozen && siteFrozen:
		verdict = "провайдер замораживает сеть Cloudflare по адресам, включая адреса Discord: локальный обход здесь бессилен, нужен внешний VPN"
	case addrFrozen:
		verdict = "провайдер замораживает адреса Discord независимо от имени узла: локальный обход здесь бессилен, нужен внешний VPN"
	case addrErr != nil:
		verdict = "адрес Discord постороннее имя не обслуживает, проверка по адресу не удалась"
	case siteFrozen:
		verdict = "адреса Discord провайдер не режет (посторонний узел Cloudflare заморожен по своему адресу): Discord он узнаёт по имени узла, помогает только подбор стратегии"
	}
	return fmt.Sprintf("посторонний узел Cloudflare: %s; адрес Discord с посторонним именем: %s; вывод: %s",
		part(siteBytes, siteErr), part(addrBytes, addrErr), verdict)
}

func discordControlCheck(ctx context.Context, dial netbind.DialContextFunc) string {
	siteBytes, siteErr := discordControlFetch(ctx, dial, discordControlHost)
	addrBytes, addrErr := discordControlFetch(ctx, dial, "discord.com")
	return discordControlVerdict(siteBytes, siteErr, addrBytes, addrErr)
}

const (
	discordUpdateManifestURL = "https://updates.discord.com/distributions/app/manifests/latest?channel=stable&platform=win&arch=x64"
	discordUpdatePackageSize = 1 << 20
	discordUpdateMinBytes    = 64 << 10
)

func discordUpdateURL(body []byte) (string, error) {
	var manifest struct {
		Full struct {
			URL string `json:"url"`
		} `json:"full"`
		Deltas []struct {
			URL string `json:"url"`
		} `json:"deltas"`
	}
	if err := json.Unmarshal(body, &manifest); err != nil {
		return "", fmt.Errorf("не удалось разобрать манифест: %w", err)
	}
	selected := ""
	for _, delta := range manifest.Deltas {
		if candidate := strings.TrimSpace(delta.URL); candidate != "" {
			selected = candidate
			break
		}
	}
	if selected == "" {
		selected = strings.TrimSpace(manifest.Full.URL)
	}
	if selected == "" {
		return "", errors.New("в манифесте нет URL пакета")
	}
	parsed, err := url.Parse(selected)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" {
		return "", fmt.Errorf("некорректный URL пакета %q", selected)
	}
	return selected, nil
}

func discordUpdateSelfCheck(ctx context.Context, route string, dial netbind.DialContextFunc, logger *slog.Logger) {
	result, _, _ := discordUpdateCheckAttempt(ctx, dial)
	if ctx.Err() == nil {
		logger.Info("самопроверка Discord: обновление", "маршрут", route, "итог", result)
	}
}

func discordUpdateCheckAttempt(ctx context.Context, dial netbind.DialContextFunc) (string, string, bool) {
	transport := &http.Transport{Proxy: nil, DialContext: dial, ForceAttemptHTTP2: true, DisableCompression: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	fetch := func(target, rangeHeader string, limit int64) ([]byte, time.Duration, error) {
		requestCtx, cancel := context.WithTimeout(ctx, 7*time.Second)
		defer cancel()
		start := time.Now()
		req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, target, nil)
		if err != nil {
			return nil, time.Since(start), err
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36")
		req.Header.Set("Accept-Encoding", "identity")
		if rangeHeader != "" {
			req.Header.Set("Range", rangeHeader)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, time.Since(start), err
		}
		defer resp.Body.Close()
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, limit))
		elapsed := time.Since(start)
		if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
			return body, elapsed, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		if readErr != nil {
			return body, elapsed, readErr
		}
		return body, elapsed, nil
	}

	manifest, manifestTime, err := fetch(discordUpdateManifestURL, "", 1<<20)
	if err != nil {
		return fmt.Sprintf("манифест ошибка (%d байт за %d мс): %v", len(manifest), manifestTime.Milliseconds(), err), "updates.discord.com", false
	}
	packageURL, err := discordUpdateURL(manifest)
	if err != nil {
		return fmt.Sprintf("манифест ошибка (%d байт за %d мс): %v", len(manifest), manifestTime.Milliseconds(), err), "updates.discord.com", false
	}
	parsedURL, _ := url.Parse(packageURL)
	packageHost := parsedURL.Hostname()

	pkg, packageTime, err := fetch(packageURL, "bytes=0-1048575", discordUpdatePackageSize)
	if err == nil && len(pkg) < discordUpdateMinBytes {
		err = fmt.Errorf("прочитано меньше 64 КиБ")
	}
	if err != nil {
		return fmt.Sprintf("манифест ok (%d байт за %d мс); пакет ошибка (%d байт за %d мс): %v",
			len(manifest), manifestTime.Milliseconds(), len(pkg), packageTime.Milliseconds(), err), packageHost, false
	}
	return fmt.Sprintf("манифест ok (%d байт за %d мс); пакет ok (%d байт за %d мс)",
		len(manifest), manifestTime.Milliseconds(), len(pkg), packageTime.Milliseconds()), packageHost, true
}

func discordSelfCheck(ctx context.Context, dial netbind.DialContextFunc, host string) string {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	start := time.Now()
	conn, err := dial(ctx, "tcp4", net.JoinHostPort(host, "443"))
	if err != nil {
		return "TCP не установлен: " + err.Error()
	}
	defer conn.Close()
	remote := conn.RemoteAddr().String()
	tcpTime := time.Since(start).Milliseconds()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	tlsConn := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return fmt.Sprintf("TLS сорван (%s, TCP %d мс): %v", remote, tcpTime, err)
	}
	result := fmt.Sprintf("ok (%s, TCP %d мс, TLS %d мс)", remote, tcpTime, time.Since(start).Milliseconds())
	if host != "gateway.discord.gg" {
		return result
	}
	// Для gateway одного TLS мало: клиент стоит на «Starting…», пока не
	// поднимется WebSocket. Проверяем сам апгрейд.
	request := "GET /?v=10&encoding=json HTTP/1.1\r\nHost: " + host + "\r\n" +
		"Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: https://discord.com\r\n\r\n"
	if _, err := io.WriteString(tlsConn, request); err != nil {
		return result + "; WebSocket: запрос не отправлен: " + err.Error()
	}
	response, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil {
		return result + "; WebSocket: нет ответа: " + err.Error()
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSwitchingProtocols {
		return fmt.Sprintf("%s; WebSocket ОТКАЗ: HTTP %d", result, response.StatusCode)
	}
	return result + "; WebSocket ok"
}
