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
	"sync/atomic"
	"time"

	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/discordproxy"
	"github.com/fitting-1c/evasion/internal/gamefilter"
	"github.com/fitting-1c/evasion/internal/netbind"
	"github.com/fitting-1c/evasion/internal/proxy"
	"github.com/fitting-1c/evasion/internal/windivert"
)

const defaultDiscordTunnelListen = "127.0.0.1:17657"

// discordDirectProxy — loopback CONNECT-прокси Discord, чьи исходящие
// соединения привязаны к физическому адаптеру. Поднимается, когда маршрут по
// умолчанию занят сторонним VPN: Discord идёт мимо туннеля и под десинк.
type discordDirectProxy struct {
	Listen string
	// Meta — резерв WARP для Instagram, Threads и YouTube (nil, если не поднят).
	Meta   *metaReserve
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
}

func startDiscordDirectProxy(parent context.Context, route netbind.Route, listen string, logger *slog.Logger) (*discordDirectProxy, error) {
	ln, err := net.Listen("tcp4", listen)
	if err != nil {
		return nil, fmt.Errorf("не удалось открыть локальный прокси Discord: %w", err)
	}
	ctx, cancel := context.WithCancel(parent)
	p := &discordDirectProxy{Listen: ln.Addr().String(), cancel: cancel, done: make(chan struct{})}
	server := &discordproxy.Server{
		Dial:        discordproxy.DialContextFunc(netbind.Dialer(route.Physical.Index)),
		Passthrough: (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		// Сигнальные соединения голосовых серверов остаются в VPN всегда:
		// проверка прямого пути их не покрывает, а на прямом пути провайдер
		// душит их после рукопожатия — клиент виснет на аутентификации.
		Reroute:   func(host string) bool { return isDiscordVoiceHost(host) || !discordDirectProven.Load() },
		Logger:    logger,
		StatsFile: discordProxyStatsPath,
	}
	voice := newVoiceRouter(route.Physical, logger)
	voice.Preload()
	stopVoice := startVoiceObserver(ctx, route, voice, func() int {
		return server.Drop(isDiscordVoiceHost)
	}, logger)
	go func() {
		_ = server.Serve(ctx, ln)
		stopVoice()
		voice.Close()
		close(p.done)
	}()
	return p, nil
}

// startDiscordWatchProxy — тот же loopback-прокси для сети без стороннего VPN.
// Маршрут он не меняет: соединения идут обычным путём под десинк. Нужен он,
// чтобы журнал показывал, на каком узле застрял клиент, и чтобы соединение без
// ответа обрывалось сразу — клиент повторяет его уже со следующей стратегией.
func startDiscordWatchProxy(parent context.Context, listen string, metaDomains, youtubeDomains []string, logger *slog.Logger) (*discordDirectProxy, error) {
	ln, err := net.Listen("tcp4", listen)
	if err != nil {
		return nil, fmt.Errorf("не удалось открыть локальный прокси Discord: %w", err)
	}
	ctx, cancel := context.WithCancel(parent)
	p := &discordDirectProxy{Listen: ln.Addr().String(), cancel: cancel, done: make(chan struct{})}
	dial := discordproxy.DialContextFunc((&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext)
	picker := newDiscordAddrPicker(netbind.DialContextFunc(dial), logger)
	picker.path, picker.pin, picker.unpin = discordAddrPath, pinDiscordAddrBlock, unpinDiscordAddrBlock
	// Через тот же прокси идут домены Instagram и Threads, которые браузер
	// приводит сюда по сценарию прокси: их соединения замерзали под обходом.
	passthrough := dial
	var meta *metaReserve
	if len(metaDomains) > 0 || len(youtubeDomains) > 0 {
		meta = newMetaReserve(ctx, defaultStateDir, metaDomains, dial, windowsPACSettings{}, p.Listen, logger)
		meta.allowYouTube(youtubeDomains)
		passthrough = meta.Dial
		p.Meta = meta
	}
	var server *discordproxy.Server
	picker.onPick = func() { server.Drop(discordAddrHost) }
	split := newHelloSplit(logger)
	server = &discordproxy.Server{Dial: picker.dial, Passthrough: passthrough, NoReply: discordNoReply, Logger: logger, StatsFile: discordProxyStatsPath, SplitHello: split.enabled, OnStall: func(host string) {
		split.stalled(host)
		if discordAddrHost(host) {
			picker.recheck()
		}
		if report := discordStallReport.Load(); report != nil {
			(*report)(host)
		}
	}}
	reconnectVoice := func() { server.Drop(isDiscordVoiceHost) }
	voiceReconnect.Store(&reconnectVoice)
	context.AfterFunc(ctx, func() { voiceReconnect.CompareAndSwap(&reconnectVoice, nil) })
	if meta != nil {
		server.PAC = meta.PAC
	}
	picker.restore()
	pickerDone := make(chan struct{})
	go func() { picker.run(ctx); close(pickerDone) }()
	go func() {
		_ = server.Serve(ctx, ln)
		if meta != nil {
			meta.Close()
		}
		<-pickerDone
		close(p.done)
	}()
	return p, nil
}

// startMetaProxy — loopback-прокси только для резерва WARP Instagram, Threads и
// YouTube, когда прокси Discord не поднят (Discord выключен в списке
// сервисов). Браузер приводит сюда лишь домены из сценария прокси; узлы
// Discord он не обслуживает.
func startMetaProxy(parent context.Context, listen string, metaDomains, youtubeDomains []string, logger *slog.Logger) (*discordDirectProxy, error) {
	ln, err := net.Listen("tcp4", listen)
	if err != nil {
		return nil, fmt.Errorf("не удалось открыть локальный прокси резерва WARP: %w", err)
	}
	ctx, cancel := context.WithCancel(parent)
	p := &discordDirectProxy{Listen: ln.Addr().String(), cancel: cancel, done: make(chan struct{})}
	direct := (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	meta := newMetaReserve(ctx, defaultStateDir, metaDomains, direct, windowsPACSettings{}, p.Listen, logger)
	meta.allowYouTube(youtubeDomains)
	p.Meta = meta
	server := &discordproxy.Server{
		Dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("Discord выключен в списке сервисов")
		},
		Passthrough: meta.Dial,
		PAC:         meta.PAC,
		Logger:      logger,
	}
	go func() {
		_ = server.Serve(ctx, ln)
		meta.Close()
		close(p.done)
	}()
	return p, nil
}

// discordProxyStatsPath — сводка соединений клиента Discord для отчёта об ошибке.
var discordProxyStatsPath = filepath.Join(defaultStateDir, "discord-proxy.json")

// discordNoReply — сколько ждать первого байта ответа узла Discord. Рукопожатие
// у живого соединения укладывается в сотни миллисекунд.
const discordNoReply = 5 * time.Second

// discordStallReport — куда прокси сообщает о соединении, застрявшем в начале:
// перехват засчитывает срыв текущей стратегии узла. Задаётся после сборки
// провайдера стратегий.
var discordStallReport atomic.Pointer[func(host string)]

// newDiscordStallReport засчитывает срыв стратегии, действующей сейчас для
// узла. Срывы по одному узлу чаще раза в 2 секунды сливаются в один: клиент
// открывает соединения пачкой, и пачка не должна прокрутить всю ротацию.
func newDiscordStallReport(provider proxy.StrategyProvider, reporter interface {
	ReportFailure(sni string, failed core.StrategyID)
}) func(host string) {
	var mu sync.Mutex
	last := map[string]time.Time{}
	return func(host string) {
		now := time.Now()
		mu.Lock()
		recent := now.Sub(last[host]) < 2*time.Second
		if !recent {
			last[host] = now
		}
		mu.Unlock()
		if recent {
			return
		}
		sel := provider.Select(proxy.ConnMeta{Host: host, SNI: host, Port: 443, IsClientHello: true})
		if sel.Strategy != nil {
			reporter.ReportFailure(host, sel.ID)
		}
	}
}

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
		// VPN в режиме прокси туннеля не создаёт: маршрут прежний, но программы,
		// читающие настройки Windows, ходят через него.
		logProxyVPN(logger, currentProxyVPN(), route.Default.Name)
		return route
	}
	windivert.SetExcludedInterface(route.Default.Index)
	logger.Warn("обнаружен сторонний VPN: его интерфейс исключён из обхода",
		"vpn", route.Default.Name, "адаптер", route.Physical.Name)
	return route
}

// proxyVPN — сторонний VPN без туннеля: прокси в настройках Windows или, если
// его там нет, запущенная программа VPN с собственным локальным портом.
type proxyVPN struct{ proxy, client string }

func currentProxyVPN() proxyVPN {
	if settings, err := (windowsPACSettings{}).Snapshot(); err == nil {
		if proxy := foreignProxy(settings); proxy != "" {
			return proxyVPN{proxy: proxy}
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
		logger.Warn("маршрут по умолчанию: VPN-туннеля нет, в Windows включён сторонний прокси", "прокси", v.proxy, "по_умолчанию", adapter)
	case v.client != "":
		logger.Warn("маршрут по умолчанию: VPN-туннеля нет, запущен VPN-клиент", "клиент", v.client, "по_умолчанию", adapter)
	default:
		logger.Info("маршрут по умолчанию: стороннего VPN нет", "по_умолчанию", adapter)
	}
}

// watchProxyVPN пишет в журнал, когда VPN в режиме прокси включили или
// выключили при работающем обходе. Смена подтверждается второй проверкой:
// клиент меняет настройки в несколько шагов.
func watchProxyVPN(ctx context.Context, detect func() proxyVPN, interval time.Duration, changed func(proxyVPN)) {
	current, candidate, streak := detect(), proxyVPN{}, 0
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
func startDiscordSelfCheck(ctx context.Context, route netbind.Route, logger *slog.Logger) {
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
		if route.Tunnel {
			paths = append(paths, struct {
				name string
				dial netbind.DialContextFunc
			}{"мимо VPN", netbind.Dialer(route.Physical.Index)})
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
			discordUpdateSelfCheck(ctx, path.name, path.dial, !route.Tunnel, downloaded, logger)
		}
		if !route.Tunnel {
			return
		}
		// При стороннем VPN Discord идёт через VPN, пока тот отвечает: на
		// прямом пути провайдер то пропускает соединения, то замораживает их
		// после рукопожатия, и разовая удачная проверка этого не ловит. Прямой
		// путь — резерв: на него Discord уходит, только когда путь через VPN
		// дважды подряд не прошёл обмен, а прямой дважды подряд прошёл.
		// Проверка идёт всё время работы и возвращает Discord в VPN, как только
		// тот оживает.
		direct := netbind.Dialer(route.Physical.Index)
		viaVPN := (&net.Dialer{Timeout: 10 * time.Second}).DialContext
		var gate discordDirectGate
		vpnFails, bothDown := 0, false
		for {
			vpnErr := discordGatewayExchange(ctx, viaVPN)
			if ctx.Err() != nil {
				return
			}
			if vpnErr == nil {
				vpnFails = 0
			} else {
				vpnFails++
			}
			useDirect, reason := false, ""
			if vpnFails >= 2 {
				if err := discordGatewayExchange(ctx, direct); err != nil {
					reason = "обмен с gateway: " + err.Error()
				} else if download, ok := discordDownloadCheck(ctx, direct); !ok {
					reason = "загрузка: " + download
				}
				if ctx.Err() != nil {
					return
				}
				useDirect, _ = gate.observe(reason == "")
			} else {
				gate = discordDirectGate{}
			}
			was := discordDirectProven.Swap(useDirect)
			switch {
			case useDirect && !was:
				logger.Warn("Discord: путь через VPN не отвечает, прямой прошёл полный обмен — новые соединения идут напрямую", "vpn", vpnErr)
			case !useDirect && was && vpnFails == 0:
				logger.Info("Discord: путь через VPN снова отвечает, новые соединения идут через VPN")
			case !useDirect && was:
				logger.Warn("Discord: прямой путь перестал работать, соединения идут через VPN", "причина", reason)
			}
			down := vpnFails >= 2 && reason != ""
			if down && !bothDown {
				logger.Warn("Discord не отвечает ни через VPN, ни напрямую", "vpn", vpnErr, "напрямую", reason)
			}
			bothDown = down
			wait := 2 * time.Minute
			switch {
			case vpnFails == 1:
				wait = 10 * time.Second
			case vpnFails >= 2 && reason == "" && !useDirect:
				wait = 5 * time.Second
			case vpnFails >= 2:
				wait = 30 * time.Second
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
	}()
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
	fetch := func(url string) ([]byte, int64, error) {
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
	}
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

// discordAdoptStrategy переносит действующую стратегию одной группы на
// другую; задаётся вместе с discordStallReport.
var discordAdoptStrategy atomic.Pointer[func(from, to string) (core.StrategyID, bool)]

// discordUpdateSelfCheck повторяет шаги модуля обновления Discord: манифест с
// updates.discord.com и начало пакета. При adapt срыв засчитывается стратегии
// узла и проверка идёт заново на следующей; webProven — большая загрузка с
// discord.com только что прошла, и её стратегия пробуется первой.
func discordUpdateSelfCheck(ctx context.Context, route string, dial netbind.DialContextFunc, adapt, webProven bool, logger *slog.Logger) {
	retry := adapt && waitForDiscordStallReport(ctx)
	if ctx.Err() != nil {
		return
	}
	attempts := 1
	if retry {
		attempts = 10
	}
	for attempt := 1; attempt <= attempts; attempt++ {
		result, host, ok := discordUpdateCheckAttempt(ctx, dial)
		if ctx.Err() != nil {
			return
		}
		logger.Info("самопроверка Discord: обновление",
			"маршрут", route, "итог", result, "попытка", attempt)
		if ok || !retry || attempt == attempts {
			return
		}
		adopted := false
		if attempt == 1 && webProven {
			group := "discord_updates"
			if host != "updates.discord.com" {
				group = "discord_cdn"
			}
			if adopt := discordAdoptStrategy.Load(); adopt != nil {
				var id core.StrategyID
				if id, adopted = (*adopt)("discord_web", group); adopted {
					logger.Info("самопроверка Discord: обновлению назначена стратегия, на которой прошла загрузка с discord.com", "группа", group, "strategy", id)
				}
			}
		}
		if report := discordStallReport.Load(); !adopted && report != nil && *report != nil {
			(*report)(host)
		}
		timer := time.NewTimer(3 * time.Second)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return
		case <-timer.C:
		}
	}
}

func waitForDiscordStallReport(ctx context.Context) bool {
	hasReporter := func() bool {
		report := discordStallReport.Load()
		return report != nil && *report != nil
	}
	if hasReporter() {
		return true
	}
	timeout := time.NewTimer(10 * time.Second)
	defer timeout.Stop()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-timeout.C:
			return hasReporter()
		case <-ticker.C:
			if hasReporter() {
				return true
			}
		}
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
