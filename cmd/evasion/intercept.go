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
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/fitting-1c/evasion/dnsshield"
	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/config"
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/dnsproxy"
	"github.com/fitting-1c/evasion/internal/flow"
	"github.com/fitting-1c/evasion/internal/intercept"
	"github.com/fitting-1c/evasion/internal/iplist"
	"github.com/fitting-1c/evasion/internal/netbind"
	"github.com/fitting-1c/evasion/internal/packet"
	"github.com/fitting-1c/evasion/internal/packetexec"
	"github.com/fitting-1c/evasion/internal/proxy"
	"github.com/fitting-1c/evasion/internal/rtcredirect"
	"github.com/fitting-1c/evasion/internal/strategy"
	"github.com/fitting-1c/evasion/internal/telegramtune"
	"github.com/fitting-1c/evasion/internal/tunnel"
	"github.com/fitting-1c/evasion/internal/windivert"
	"github.com/fitting-1c/evasion/internal/youtubetune"
)

type sandboxCaptureSource struct {
	*windivert.Handle
	onError func(error)
}

func (s sandboxCaptureSource) Recv() (capture.Packet, error) {
	pkt, err := s.Handle.Recv()
	if err != nil {
		s.onError(err)
	}
	return pkt, err
}

type youtubePacketSink struct{ capture.PacketSink }

func (s youtubePacketSink) Send(p capture.Packet) error {
	d, err := packet.Dissect(p.Data)
	if err == nil && d.Version == packet.Version4 {
		if h, ok := d.IPv4(p.Data); ok && h.FragOffset() == 0 && h.Flags()&0x01 == 0 {
			h.SetID(0)
			h.RecomputeChecksum()
		}
	}
	return s.PacketSink.Send(p)
}

func openYouTubePacketSender(logger *slog.Logger) (func(string) capture.PacketSink, func()) {
	// Separate capture and injection stages so later filters do not reprocess
	// the deliberately reordered ClientHello segments.
	h, err := windivert.OpenPriority("false", pipelinePriorityYouTubeSend)
	if err != nil {
		logger.Warn("отдельный канал отправки YouTube недоступен; используется обычный", "err", err)
		return nil, func() {}
	}
	sink := youtubePacketSink{h}
	return func(sni string) capture.PacketSink {
		if youtubetune.IsYouTube(sni) {
			return sink
		}
		return nil
	}, func() { _ = h.Close() }
}

// Параметры контура перехвата. В конфиг пока не вынесены: второго потребителя у
// них нет, а значения консервативны. Вынести — когда понадобится настройка.
const (
	// interceptSegments — сегменты, по которым движок что-то решает: с данными
	// или с флагами жизненного цикла потока.
	interceptSegments = "(tcp.PayloadLength > 0 or tcp.Syn or tcp.Fin or tcp.Rst)"
	// notLocalDestinations — адресат выходит за провайдера: не петля, не
	// домашняя сеть и не link-local. Записано без «not (...)»: драйвер WinDivert
	// отрицает только отдельное условие, а не выражение в скобках (иначе код 87).
	notLocalDestinations = "not loopback and (not ip or (" +
		"(ip.DstAddr < 127.0.0.0 or ip.DstAddr > 127.255.255.255)" +
		" and (ip.DstAddr < 10.0.0.0 or ip.DstAddr > 10.255.255.255)" +
		" and (ip.DstAddr < 172.16.0.0 or ip.DstAddr > 172.31.255.255)" +
		" and (ip.DstAddr < 192.168.0.0 or ip.DstAddr > 192.168.255.255)" +
		" and (ip.DstAddr < 169.254.0.0 or ip.DstAddr > 169.254.255.255)))"
	// rtcRedirectTarget — живой порт, на который уводятся душимые RTC-порты.
	// 8443 выбран, потому что на нём голос discord.media стабилен, а входящего
	// чужого трафика на нём почти нет (в отличие от 443) — фильтр входящих узкий.
	rtcRedirectTarget = 8443
	// flowCapacity — ёмкость таблицы потоков; при переполнении новые потоки идут
	// прозрачно, без вытеснения (4.4).
	flowCapacity = 4096
	// engineHangExitCode — код выхода при срабатывании сторожа зависания.
	engineHangExitCode = 75
	// flowTTL — срок жизни записи потока без обновления.
	flowTTL = 2 * time.Minute
	// ksInterval, ksFailThreshold — период и порог killswitch: столько подряд
	// неудачных проверок связности поднимают прозрачный режим (1.6).
	ksInterval      = 10 * time.Second
	ksFailThreshold = 3
)

var (
	interceptPortList = []uint16{443, 2053, 2083, 2087, 2096, 8443}
	interceptPorts    = makePortPredicate("tcp.DstPort", interceptPortList)
	// interceptFilter — фильтр WinDivert: исходящие TCP к HTTPS-портам и не наши
	// собственные инъекции. Узкий фильтр оставляет движку только начало TLS-
	// соединений; "not impostor" исключает повторный перехват своих инъекций.
	// Локальные адресаты (петля, домашняя сеть, link-local) отсекает сам
	// драйвер: сервисов из списка там нет, движку эти пакеты не нужны.
	interceptFilter = "outbound and tcp and " + interceptPorts + " and " + interceptSegments +
		" and not impostor and " + notLocalDestinations
	// interceptFilterRedirect расширяет фильтр входящими с живого порта 8443:
	// rtcredirect восстанавливает им исходный порт назначения. Чистые ACK не
	// отсекаются, поскольку декоратору нужно переписать каждый исходящий сегмент.
	interceptFilterRedirect = "((outbound and tcp and " + interceptPorts + " and " + notLocalDestinations +
		") or (inbound and tcp and tcp.SrcPort == 8443)) and not impostor"
	inboundObserveFilter = "inbound and tcp and ((tcp.Syn and tcp.Ack) or tcp.Rst) and " +
		makePortPredicate("tcp.SrcPort", interceptPortList)
)

func makePortPredicate(field string, ports []uint16) string {
	parts := make([]string, len(ports))
	for i, port := range ports {
		parts[i] = fmt.Sprintf("%s == %d", field, port)
	}
	return "(" + strings.Join(parts, " or ") + ")"
}

// makePortExclusion — условие «порт не из списка» без «not (...)», которое
// драйвер WinDivert не принимает.
func makePortExclusion(field string, ports []uint16) string {
	parts := make([]string, len(ports))
	for i, port := range ports {
		parts[i] = fmt.Sprintf("%s != %d", field, port)
	}
	return "(" + strings.Join(parts, " and ") + ")"
}

// rtcRedirectFrom — душимые TSPU RTC-порты Cloudflare, которые при --rtc-redirect
// уводятся на rtcRedirectTarget. Это измеренная карта (443/8443 живые, эти —
// душатся после рукопожатия). Вынесена отдельным списком намеренно: это та
// величина, которой в дальнейшем будет управлять автоподстройка портов —
// по живучести потоков, как автопилот управляет выбором стратегии.
var rtcRedirectFrom = []uint16{2053, 2083, 2087, 2096}

// interceptInfo — машинно-читаемое описание запуска перехвата (вывод --json).
type interceptInfo struct {
	Mode            string   `json:"mode"`
	Filter          string   `json:"filter"`
	Observe         bool     `json:"observe"`
	Domains         []string `json:"domains"`
	StrategyID      string   `json:"strategy_id"`
	StrategyApplies bool     `json:"strategy_applies"`
	// Auto — включён авто-подбор стратегии из портфеля.
	Auto bool `json:"auto"`
	// QUICBlock — активна ли именно БЛОКИРОВКА QUIC к группам (совместимость).
	QUICBlock bool `json:"quic_block"`
	// QUICMode — режим обработки QUIC к группам: block, desync, off (3.3).
	QUICMode string `json:"quic_mode"`
	// DiscordProxy — loopback HTTP CONNECT-прокси резервного маршрута Discord.
	DiscordProxy string `json:"discord_proxy,omitempty"`
	// DiscordProxyForce — Discord обязан идти через DiscordProxy: маршрут по
	// умолчанию занят сторонним VPN, прокси ведёт мимо него.
	DiscordProxyForce bool `json:"discord_proxy_force,omitempty"`
	// YouTubeProxy — отдельный loopback CONNECT/PAC-прокси автоматического резерва YouTube.
	YouTubeProxy string `json:"youtube_proxy,omitempty"`
	// Overrides — подгрупповые переопределения стратегий (cfg.Strategies) в
	// порядке применения. Пусто, если переопределений нет (поведение прежнее).
	Overrides []overrideInfo `json:"overrides,omitempty"`
	// IPList — число применяемых записей пользовательского списка IP (--ip-list).
	IPList int `json:"ip_list,omitempty"`
	// TelegramBypassProfile — активный профиль обхода DPI для адресов Telegram.
	TelegramBypassProfile string `json:"telegram_bypass_profile,omitempty"`
}

// overrideInfo — одно подгрупповое правило: имя группы и идентификатор её
// стратегии. Нужно владельцу для быстрой диагностики — видеть, какая
// стратегия привязана к какой группе, без разбора полей конфига.
type overrideInfo struct {
	Group      string `json:"group"`
	StrategyID string `json:"strategy_id"`
}

// buildInterceptProvider собирает провайдера стратегий для режима intercept.
//
// Если cfg.Strategies пуст и радиус равен groups, возвращает обычный
// GroupProvider (одна стратегия на выбранный радиус). Для all и при
// переопределениях собирает
// MultiGroupProvider: для каждой группы из cfg.Strategies, попавшей в
// выбранный радиус (--groups), создаёт матчер по её доменам и привязывает её
// стратегию; хосты вне любой подгруппы идут в fallback.
//
// Правила сортируются по имени группы — чтобы разные запуски давали один и
// тот же порядок, и чтобы владелец мог понять, какая выиграет при пересечении
// доменов (это не частый случай, но «первая по имени» — предсказуемо).
func buildInterceptProvider(cfg *config.Config, radius *config.DomainSet, groupNames []string, defStrategy *strategy.Strategy, logger *slog.Logger) (proxy.StrategyProvider, []overrideInfo, error) {
	// Поведение прежнее: без strategies работает одна общая стратегия.
	if len(cfg.Strategies) == 0 && cfg.Radius.Mode != config.RadiusAll {
		p, err := proxy.NewGroupProvider(defStrategy, radius)
		return p, nil, err
	}

	// Если --groups задан, честно уважаем выбор: применяем только те
	// переопределения, чьи группы попали в радиус. Про остальные тихо молчим
	// (владелец их исключил, и напоминать об этом каждым запуском шумно).
	allowed := map[string]bool{}
	if len(groupNames) == 0 {
		for name := range cfg.Groups {
			allowed[name] = true
		}
	} else {
		for _, name := range groupNames {
			allowed[name] = true
		}
	}

	// Детерминированный порядок — ключи cfg.Strategies отсортированы по имени.
	ordered := make([]string, 0, len(cfg.Strategies))
	for name := range cfg.Strategies {
		if !allowed[name] {
			continue
		}
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)

	rules := make([]proxy.GroupRule, 0, len(ordered))
	infos := make([]overrideInfo, 0, len(ordered))
	for _, name := range ordered {
		// Матчер подгруппы — DomainSet по этой одной группе. Безопасно
		// неподтверждённую опечатку мы бы отвергли на validate, поэтому
		// здесь ошибка маловероятна, но пропускать её нельзя (0.3).
		gs, err := cfg.DomainSet([]string{name})
		if err != nil {
			return nil, nil, fmt.Errorf("собираю правило группы %q: %w", name, err)
		}
		// Приоритет: если у группы есть ротация, передаём её, иначе
		// одиночную стратегию.
		rule := proxy.GroupRule{Name: name, Matcher: gs}
		if rotList := cfg.StrategiesRotation[name]; len(rotList) > 0 {
			rule.Strategies = rotList
			ids := make([]string, 0, len(rotList))
			for _, s := range rotList {
				ids = append(ids, s.ID.String())
			}
			infos = append(infos, overrideInfo{Group: name, StrategyID: ids[0]})
			logger.Info("стратегия по группе (ротация)",
				"группа", name, "стратегий", len(rotList), "ids", strings.Join(ids, ","))
		} else {
			s := cfg.Strategies[name]
			rule.Strategy = s
			infos = append(infos, overrideInfo{Group: name, StrategyID: s.ID.String()})
			logger.Info("стратегия по группе", "группа", name, "стратегия", s.ID.String())
		}
		rules = append(rules, rule)
	}

	var fallbackMatcher proxy.HostMatcher = radius
	if cfg.Radius.Mode == config.RadiusAll {
		fallbackMatcher = newAllRadiusMatcher(cfg.Radius.Exclude)
	}
	p, err := proxy.NewMultiGroupProvider(rules, defStrategy, fallbackMatcher)
	if err != nil {
		return nil, nil, err
	}
	if cfg.Radius.Mode == config.RadiusAll {
		p.SetFallbackFailureBypass(true)
	}
	return p, infos, nil
}

type interceptOptions struct {
	ctx                        context.Context
	cfg                        *config.Config
	domainSet                  *config.DomainSet
	groupNames                 []string
	logger                     *slog.Logger
	jsonOut, auto, search      bool
	voice                      voiceMode
	redirect                   bool
	ytStartProfile, ipListPath string
	albionRoute                bool
	discordVoiceWARP           bool
	// discordOff — Discord выключен в интерфейсе: ни прокси, ни проверок, ни
	// десинка его голоса.
	discordOff bool
}

// runIntercept запускает системный перехват этапа 1 через WinDivert.
//
// Собирает конвейер windivert → flow → policy → packetexec → intercept и сторож
// killswitch. На не-Windows windivert.Open возвращает ошибку (стаб), и команда
// честно откажет, а не притворится работающей.
//
// groupNames — выбранные группы радиуса (из --groups). Пусто значит «все
// группы конфига»; это тот же список, по которому собран domainSet. Нужен
// отдельно, чтобы при --groups отобрать те записи cfg.Strategies, которые
// попадают в выбранный радиус, а остальные тихо пропустить (ошибкой это не
// является: радиус выбирают, strategies — лишь способ разнести его).
func runIntercept(opts interceptOptions) error {
	ctx, cfg, domainSet, groupNames, logger := opts.ctx, opts.cfg, opts.domainSet, opts.groupNames, opts.logger
	jsonOut, auto, search, voice, redirect := opts.jsonOut, opts.auto, opts.search, opts.voice, opts.redirect
	ytStartProfile, ipListPath := opts.ytStartProfile, opts.ipListPath
	if !auto {
		domainSet, _ = prepareYouTubeAuto(cfg, domainSet, groupNames)
	}
	// Права администратора на этапе 1 обязательны: WinDivert при первом
	// обращении ставит драйвер. Проверяем заранее, чтобы отказать внятно, а не
	// падать внутри WinDivertOpen.
	if elev, checked := elevated(); checked && !elev {
		return errors.New("режим intercept требует прав администратора (драйвер WinDivert)")
	}

	// Защита от двух движков на одном фильтре (инвариант 1.1): acquire
	// mutex-файла state/engine.lock. Второй запуск с тем же фильтром отказывает
	// с ErrConflict и внятным сообщением. Разные фильтры (--auto кейс) — не
	// конфликт. Крах процесса оставит запись, но следующий запуск увидит, что
	// PID не жив, и выбросит её сам.
	lock, err := acquireEngineLock(interceptFilter)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()

	// В режиме наблюдения трафик не меняется, значит и игру в туннель не уводим.
	if opts.albionRoute && !cfg.Observe {
		albionCtx, stopAlbion := context.WithCancel(ctx)
		wait := startAlbionRoute(albionCtx, defaultStateDir, logger)
		defer func() { stopAlbion(); wait() }()
	}

	discordListen := ""
	discordForce := false
	route := detectBypassRoute(logger)
	var discordTrace *discordPacketTrace
	var onHelloDecision func(capture.Packet, string, core.StrategyID, string)
	if runtime.GOOS == "windows" && !opts.discordOff {
		var excluded uint32
		if route.Tunnel {
			excluded = route.Default.Index
		}
		discordTrace = newDiscordPacketTrace(logger, route.Tunnel, excluded)
		if discordTrace != nil {
			onHelloDecision = discordTrace.decision
		}
	}
	var discordWake chan string
	if route.Tunnel && !opts.discordOff {
		discordWake = make(chan string, 4)
	}
	wakeDiscord := func(host string) {
		select {
		case discordWake <- host:
		default:
		}
	}
	var foreignProxy discordForeignProxy
	if !route.Tunnel && runtime.GOOS == "windows" {
		initial := currentProxyVPN()
		foreignProxy.update(initial)
		logProxyVPN(logger, initial, route.Default.Name)
		go watchProxyVPN(ctx, initial, currentProxyVPN, vpnWatchInterval, func(v proxyVPN) {
			foreignProxy.update(v)
			logProxyVPN(logger, v, route.Default.Name)
		})
	}
	if clearSiteReservePAC(windowsPACSettings{}) {
		logger.Info("резерв сайтов: снят сценарий прокси, оставшийся от прошлого запуска")
	}
	if opts.discordOff {
		// Голос Discord не трогается, но тот же перехват UDP ведёт звонки
		// Telegram: без него звонки теряют резервный туннель WARP.
		voice = voiceMode{enabled: voice.enabled && !voice.probe, telegramOnly: true}
		logger.Info("Discord выключен в списке сервисов: его трафик не трогается")
	} else if !route.Tunnel {
		startDiscordSelfCheck(ctx, discordTunnelDials{}, logger)
	}
	if !opts.discordOff && route.Tunnel && discordListen == "" {
		dp, err := startDiscordDirectProxy(ctx, route, defaultDiscordTunnelListen, logger, wakeDiscord, discordTrace)
		if err != nil {
			logger.Error("прямой маршрут Discord мимо VPN недоступен", "err", err)
			startDiscordSelfCheck(ctx, newDiscordTunnelDials(route, netbind.Dialer), logger)
		} else {
			discordListen, discordForce = dp.Listen, true
			defer dp.Close()
			logger.Info("Discord идёт мимо VPN через физический адаптер, VPN — запасной путь", "listen", discordListen, "адаптер", route.Physical.Name)
		}
	}
	// Резерв WARP для YouTube: когда ни один прямой профиль не проходит,
	// автоподбор уводит домены YouTube в тот же туннель, что Instagram.
	var warpReserve *metaReserve
	var youtubeWARPDomains []string
	var gateway tunnel.TunnelDialer
	if !cfg.Observe && domainSet.Matches("www.youtube.com", "www.youtube.com") && youtubetune.ValidateVideoGroup(cfg) == nil {
		youtubeWARPDomains = youtubetune.Domains
		if cfg.BYOGateway.Enabled {
			var err error
			gateway, err = tunnel.NewGatewayDialer(cfg.BYOGateway.Endpoint)
			if err != nil {
				logger.Warn("резерв BYO-Gateway недоступен, прямой обход не меняется", "err", err)
			}
		}
	}
	var discordReserveDomains []string
	if !opts.discordOff && !cfg.Observe {
		discordReserveDomains = discordWARPDomains
	}
	if !route.Tunnel {
		reserve, stopReserve, err := startSiteReserveDomains(ctx, defaultSiteReserveListen, defaultStateDir, metaReserveDomains(cfg.Groups, groupNames), youtubeWARPDomains, discordReserveDomains, cfg.Observe, windowsPACSettings{}, logger)
		if err != nil {
			logger.Warn("резерв сайтов не поднят", "err", err)
			writeMetaReserveStatus(defaultStateDir, metaReserveStatus{State: "listen_failed"}, logger)
		} else {
			warpReserve = reserve
			defer stopReserve()
			if reserve != nil {
				reserve.mu.Lock()
				reserve.gateway = gateway
				reserve.mu.Unlock()
				logger.Info("резерв WARP для YouTube, Instagram и Threads поднят на своём прокси, независимо от Discord", "listen", defaultSiteReserveListen)
			} else {
				writeMetaReserveStatus(defaultStateDir, metaReserveStatus{State: "disabled"}, logger)
			}
		}
	} else {
		writeMetaReserveStatus(defaultStateDir, metaReserveStatus{State: "foreign_tun"}, logger)
	}
	if !opts.discordOff && !route.Tunnel && discordListen == "" {
		dp, err := startDiscordWatchProxy(ctx, defaultDiscordTunnelListen, logger, &foreignProxy, warpReserve, discordTrace)
		if err != nil {
			logger.Warn("локальный прокси Discord не поднят, клиент идёт без него", "err", err)
		} else {
			discordListen, discordForce = dp.Listen, true
			defer dp.Close()
			logger.Info("Discord идёт через локальный прокси под обход: соединения без ответа обрываются для повтора", "listen", discordListen)
		}
	}
	// При стороннем VPN голос идёт через него; в режиме наблюдения трафик не
	// меняется.
	if opts.discordVoiceWARP && !route.Tunnel && !cfg.Observe {
		voiceCtx, stopVoiceWARP := context.WithCancel(ctx)
		wait := startDiscordVoiceWARP(voiceCtx, defaultStateDir, logger)
		defer func() { stopVoiceWARP(); wait() }()
	}
	// Устройства WARP для резерва сайтов и звонков Telegram регистрируются
	// заранее: туннель по требованию поднимается без долгой регистрации.
	if !cfg.Observe {
		var prewarm []string
		if warpReserve != nil {
			prewarm = append(prewarm, metaWARPStateFile)
		}
		if voice.enabled && !voice.probe && !auto && telegramCallTunnelSupported {
			prewarm = append(prewarm, telegramCallWARPStateFile)
		}
		go prewarmWARP(ctx, defaultStateDir, prewarm, warpPrewarmDelay, logger)
	}
	// Автопилот v2 — отдельный путь сборки: подбор идёт на выделенных
	// соединениях песочницы (5.2), отбор ведёт контур управления.
	// Режим сканера голоса (voice.probe) тоже идёт через автопилот: Discord
	// должен работать (движок поднят), иначе голос даже не пытается соединиться
	// и сканировать нечего. Вместо десинка голоса там поднимается скан UDP.
	if auto || voice.probe {
		if redirect {
			logger.Warn("--rtc-redirect не поддержан вместе с --auto, проигнорирован")
		}
		return runInterceptAuto(ctx, cfg, domainSet, logger, jsonOut, search, voice, discordListen, discordForce, ipListPath, discordTrace)
	}
	if search {
		logger.Warn("--search действует только вместе с --auto, проигнорирован")
	}

	// Фиксированная стратегия из конфига; в наблюдении — ничего (1.6).
	strat := cfg.Strategy
	if cfg.Observe {
		strat = nil
	}

	// Собираем провайдера: если в конфиге нет strategies — обычный GroupProvider
	// как и раньше (одна стратегия на весь радиус). Если есть — MultiGroupProvider
	// с подгрупповыми правилами: первая группа по порядку, в которую попал
	// хост, определяет стратегию; остальные идут в fallback (общая Strategy
	// по всему радиусу).
	provider, overrideInfos, err := buildInterceptProvider(cfg, domainSet, groupNames, strat, logger)
	if err != nil {
		return err
	}
	var rotationProvider *proxy.MultiGroupProvider
	if multi, ok := provider.(proxy.MultiGroupProvider); ok && !cfg.Observe {
		rotationProvider = &multi
		rotationProvider.SetOnExhausted(func(group, sni string) {
			logger.Warn("все стратегии группы сорвались", "группа", group)
			if strings.HasPrefix(group, "discord_") {
				wakeDiscord(sni)
			}
		})
		rotationProvider.SetOnAdvance(func(group, sni string, from, to core.StrategyID) {
			logger.Info("ротация: смена стратегии после срыва", "группа", group, "sni", sni, "было", from, "стало", to)
			// Срыв может быть не в стратегии, а в заблокированном адресе:
			// запасные адреса перепроверяются сразу, а не по расписанию.
			if metaTunneled(sni) {
				return
			}
			nudgeTransportFallback(sni)
			reportMetaStall(sni)
		})
	}

	var youtube *youtubeMux
	if !cfg.Observe && domainSet.Matches("www.youtube.com", "www.youtube.com") && youtubetune.ValidateVideoGroup(cfg) == nil {
		youtube, err = newYouTubeMux(provider, domainSet)
		if err != nil {
			return err
		}
		provider = youtube
	}
	// Свой список IP (--ip-list): обход по адресу назначения для того, что не
	// входит в группы доменов. Битый список — отказ запуска с номером строки,
	// а не молчаливая работа без него.
	ipEntries := 0
	if ipListPath != "" {
		ips, err := iplist.Load(ipListPath)
		if err != nil {
			return fmt.Errorf("список IP %s: %w", ipListPath, err)
		}
		if n := ips.Len(); n > 0 && !cfg.Observe {
			ipEntries = n
			if provider, err = newIPListProvider(provider, ips); err != nil {
				return err
			}
			logger.Info("свой список IP подключён", "записей", ipEntries)
			if stop := startIPListDesync(ctx, ips, logger); stop != nil {
				defer stop()
			}
		}
	}
	var tgBypass *telegramtune.Provider
	if !cfg.Observe {
		tgBypass, err = telegramtune.NewProvider(provider)
		if err != nil {
			return err
		}
		tgBypass.SetOnAdvance(func(fromName, toName string, fromID, toID core.StrategyID, sni string) {
			logger.Info("Telegram DPI: автоподбор стратегии", "было", fromName, "стало", toName, "sni", sni, "from_id", fromID, "to_id", toID)
		})
		stopTelegramRotation := startTelegramRotationPersistence(tgBypass, logger)
		defer stopTelegramRotation()
		provider = tgBypass
	}
	// Диагностика: периодически печатаем топ SNI в пределах радиуса. Нужна,
	// когда что-то в радиусе не работает (например, голос Discord виснет), а
	// по счётчикам engine видно только количество ClientHello — не имена. Чужие
	// SNI (не в радиусе) в лог не попадают: только счётчик, без имён.
	sniTrack := newSNITracker(domainSet, logger)

	// Единый владелец жизненного цикла всех WinDivert-дескрипторов перехвата.
	var pipeline packetPipeline
	defer pipeline.close()

	// Блокировка QUIC к радиусу (3.3): без неё фиксированная стратегия чинит
	// TCP, а приложение всё равно уходит в QUIC мимо обхода. Поднимаем до
	// движка: её трекер QUIC-only нужно повесить наблюдателем на движок.
	quicStop, quicTracker, quicOn, err := startQUICBlock(ctx, cfg, domainSet, defaultStateDir, logger)
	if err != nil {
		return err
	}
	pipeline.add(quicStop)

	// Десинк голоса Discord по UDP (эксперимент, 1.6): отдельный дескриптор на
	// высокие UDP-порты, непересекающийся с QUIC и TCP. По умолчанию выключен.
	voiceStop, _, err := startVoiceDesync(ctx, voice, cfg.Observe, logger)
	if err != nil {
		return err
	}
	pipeline.add(voiceStop)

	// Переклейка душимых RTC-портов (--rtc-redirect): при включении фильтр
	// расширяется входящими с живого порта, а источник оборачивается
	// декоратором, который уводит исходящие с душимых портов на живой ДО движка.
	// Движок при этом не меняется — ему достаётся обычный 8443.
	filter := interceptFilter
	if redirect {
		filter = interceptFilterRedirect
	}

	handle, err := windivert.OpenScopedPriority(filter, pipelinePriorityTCPIntercept)
	if err != nil {
		return err
	}
	pipeline.add(func() { _ = handle.Close() })
	sendYouTube, closeYouTubeSender := openYouTubePacketSender(logger)
	pipeline.add(closeYouTubeSender)

	var source capture.PacketSource = handle
	if redirect {
		red := rtcredirect.New(rtcRedirectFrom, rtcRedirectTarget)
		source = rtcredirect.NewSource(handle, red)
		logger.Info("переклейка RTC-портов включена",
			"с_портов", rtcRedirectFrom, "на_порт", rtcRedirectTarget)
	}

	// Journal событий и rtctrack — наблюдаемость и база для будущего автопилота v3.
	// Открываются по возможности; отказ — не фатал, журнал просто не ведётся
	// (инвариант «движок обязан работать без наблюдаемости»).
	eventsWriter, _ := openEventsWriter(logger)
	defer closeEventsWriter(eventsWriter, logger)
	rtcTracker, rtcSaver := openRTCTracker(logger)
	defer rtcSaver.Stop()
	blocklist := &rtcBlocklist{}
	observer := &liveObserver{events: eventsWriter, rtc: rtcTracker}
	// Диагностика: на каком шаге провайдер обрывает соединения к сервисам.
	diag := newConnDiag(defaultStateDir, logger)
	go func() {
		t := time.NewTicker(connDiagInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				diag.report()
				return
			case <-t.C:
				diag.report()
			}
		}
	}()
	// Автоматический обход дёргающихся голосовых серверов: ловит цикл
	// переподключений к одному `*.discord.media` и уводит Discord на другой
	// сервер, не давая крутиться минуту. Только голос — CDN/gateway не трогает.
	churn := newVoiceChurn(logger)

	engine, err := intercept.New(intercept.Options{
		IncludePacketMetadata: true,
		ShortHelloFallback:    true,
		Source:                source,
		Sink:                  handle,
		DesyncSink:            sendYouTube,
		Flows:                 flow.NewTable(flowCapacity, flowTTL, intercept.TLSHelloDetector),
		Provider:              provider,
		Exec:                  packetexec.New(),
		Parse:                 intercept.TLSHelloParser,
		Logger:                logger,
		// Цикл застрял на пакете: перехваченный HTTPS стоит в очереди
		// драйвера. Снимаем перехват сразу и выходим — оболочка поднимет
		// движок заново.
		OnHang: func(stuck time.Duration) {
			logger.Error("движок завис на обработке пакета: перехват снят, движок перезапускается", "завис", stuck.Round(time.Millisecond).String())
			_ = handle.Close()
			os.Exit(engineHangExitCode)
		},
		IgnoreFailure: selfProbePort,
		OnStall: func(sni string, desynced bool) {
			if youtube != nil {
				youtube.NoteStall(sni, desynced)
			}
			if desynced {
				diag.stall(sni)
				reportMetaStall(sni)
			}
		},
		// Трекер SNI, хук QUIC-only и детектор дёрганья голоса — все слушают
		// один поток ClientHello.
		OnClientHello: composeHooks(composeHooks(sniTrack.Observe, quicClientHelloHook(quicTracker)), churn.Observe),
		OnClientHelloAddr: func(sni string, remote netip.AddrPort) {
			if warpReserve != nil {
				warpReserve.ObserveHostIP(sni, remote.Addr())
			}
		},
		Observer: diagObserver{next: observer, diag: diag},
		// Два источника блокировки: статистика rtctrack и живой детектор
		// дёрганья голоса. SNI обходится, если его помечает любой из них.
		Blocklist:       anyBlocklist{blocklist, churn},
		OnHelloDecision: onHelloDecision,
	})
	if err != nil {
		return err
	}
	allowlist := &mobileAllowlist{}
	var youtubeWake chan<- struct{}
	if youtube != nil {
		youtubeWake = youtube.wake
	}
	go allowlist.run(ctx, logger, engine.WatchProbe, youtubeWake)
	if rotationProvider != nil {
		rotationProvider.SuspendRotationWhen(allowlist.active)
		dial := discordEvolverRouteDial(route, netbind.Dialer)
		if dial != nil {
			dial = selfProbeDial(dial)
		}
		evolver := newDiscordEvolver(*rotationProvider, dial, logger)
		if evolver != nil {
			evolver.watchProbe = engine.WatchProbe
			evolver.allowlist = allowlist.active
			evolver.wake = discordWake
			evolver.routeCurrent = func() bool { return discordEvolverRouteCurrent(route, netbind.Detect) }
		}
		stopRotationPersistence := startRotationPersistence(*rotationProvider, logger, evolver)
		if evolver != nil {
			go evolver.run(ctx)
		}
		defer stopRotationPersistence()
		active := rotationProvider.ActiveStrategies()
		for i := range overrideInfos {
			if id, ok := active[overrideInfos[i].Group]; ok {
				overrideInfos[i].StrategyID = id.String()
			}
		}
	}
	pipeline.add(startUnifiedInboundObserver(ctx, engine, youtube, logger, diag))
	pipeline.add(startSynAckWSize(ctx, cfg.SynAckWSize, cfg.Observe, logger))
	// Optional diagnostics must not be the first to open WinDivert.
	pipeline.add(discordTrace.start(ctx, openDiscordPacketTrace))
	if runtime.GOOS == "darwin" {
		if dp, derr := dnsproxy.Start(ctx, dnsproxy.Options{Listen: dnsproxy.DefaultListen, Logger: logger}); derr == nil {
			pipeline.add(dp.Close)
			logger.Info("macOS: запущен локальный DNS-прокси (dnsshield)", "listen", dp.Addr())
		} else {
			logger.Warn("macOS: локальный DNS-прокси недоступен", "ошибка", derr)
		}
	}

	youtubeListen := ""
	if youtube != nil {
		autoCtx, autoCancel := context.WithCancel(ctx)
		autoDone := make(chan struct{})
		monitor := newYouTubeRecovery(youtube, cfg, defaultStateDir)
		youtube.watchProbe = engine.WatchProbe
		monitor.allowlist = allowlist.active
		monitor.log = logger
		monitor.paused = engine.Transparent
		if !route.Tunnel {
			monitor.imagePin = newYouTubeImagePin(youtube, logger)
		}
		// Провайдер не отдаёт адреса YouTube через свой DNS — подменяем ответы
		// адресами из DNS-over-HTTPS (включается только при такой поломке).
		dnsFix := &youtubeDNSFix{ctx: ctx, logger: logger}
		defer dnsFix.close()
		monitor.onDNSBlocked = dnsFix.enable
		monitor.resetDNS = dnsFix.close
		if runtime.GOOS != "windows" {
			youtube.dial = dnsshield.Default.Dial((&net.Dialer{Timeout: 3 * time.Second}).DialContext)
		}
		if route.Tunnel {
			// Сторонний VPN: проверки и сам YouTube идут мимо туннеля, под
			// обход; VPN остаётся запасным путём.
			physical := dnsshield.DialFunc(netbind.Dialer(route.Physical.Index))
			youtube.dial = youtubePhysicalDial(dnsshield.New(physical, dnsshield.DialReserve).Dial(physical))
			yb, err := startYouTubeBypass(ctx, youtube, gateway, defaultYouTubeTunnelListen, defaultStateDir, logger)
			if err != nil {
				logger.Error("YouTube мимо VPN недоступен, он останется в VPN", "err", err)
			} else {
				youtubeListen = yb.Listen
				yb.bindRecovery(monitor, logger)
				defer yb.Close()
				logger.Info("YouTube идёт мимо VPN через физический адаптер, VPN — запасной путь", "listen", youtubeListen, "адаптер", route.Physical.Name)
			}
		} else if warpReserve != nil {
			monitor.routeName = "warp"
			monitor.tunnelActive = warpReserve.YouTubePACActive
			warpReserve.ObserveYouTube(youtube.NoteTunneledMedia)
			monitor.tunnelMeasure = warpReserve.MeasureYouTube
			monitor.setGatewayMeasure(gateway)
			monitor.route = func(enabled bool) {
				warpReserve.setYouTube(enabled, monitor.onGateway)
				monitor.routeName = "warp"
				if monitor.onGateway {
					monitor.routeName = "byo_gateway"
				}
				if enabled {
					logger.Warn("YouTube: прямой обход не проходит, включён резерв", "маршрут", monitor.routeName)
				} else {
					logger.Info("YouTube: прямой обход восстановлен, YouTube снова идёт напрямую")
				}
			}
		}
		if monitor.startProfile(ytStartProfile) {
			logger.Info("YouTube: стартовый профиль задан флагом", "профиль", ytStartProfile)
		}
		go func() { defer close(autoDone); monitor.run(autoCtx) }()
		defer func() { autoCancel(); <-autoDone }()
	} else {
		writeYouTubeJSON(filepath.Join(defaultStateDir, "youtube-health.json"), youtubeHealth{PID: enginePID(), At: time.Now().UTC(), Phase: "disabled", Profile: "current"})
	}
	// killswitch: при потере связности с контрольными целями — прозрачный режим
	// (1.6). Без контрольных целей сторож не запускается: судить о связности не
	// по чему, а глушить перехват вслепую хуже, чем не глушить.
	if len(cfg.ControlTargets) > 0 {
		go engine.Guard(ctx, controlTargetsHealthy(cfg.ControlTargets), ksInterval, ksFailThreshold)
	} else {
		logger.Warn("контрольные цели не заданы: killswitch по связности отключён")
	}

	// Активная блокировка плохих RTC-SNI: раз в N секунд пересобирается
	// blocklist из rtctrack. SNI с явными провалами (SuccessRate < 500‰ при
	// ≥3 попытках) попадают в блок, движок перестаёт туда десинкать — DPI
	// увидит открытый SNI и RST'нёт, Discord моментально следующий сервер
	// (вместо TCP RTO backoff'а). Это и даёт быстрый фидбек по
	// «пилинк→тупит→перезаход».
	if !opts.discordOff {
		go startBlocklistRefresher(ctx, blocklist, rtcTracker, logger)
	}

	tgProfile := ""
	if tgBypass != nil {
		tgProfile, _ = tgBypass.ActiveProfile()
	}
	info := interceptInfo{
		Mode:                  "intercept",
		Filter:                filter,
		Observe:               cfg.Observe,
		Domains:               domainSet.Domains(),
		Auto:                  false,
		QUICBlock:             quicOn && cfg.QUICMode == config.QUICBlock,
		QUICMode:              quicModeLabel(cfg.QUICMode, quicOn),
		StrategyApplies:       !domainSet.Empty() || (cfg.Radius.Mode == config.RadiusAll && strat != nil),
		DiscordProxy:          discordListen,
		DiscordProxyForce:     discordForce,
		YouTubeProxy:          youtubeListen,
		Overrides:             overrideInfos,
		IPList:                ipEntries,
		TelegramBypassProfile: tgProfile,
	}
	if s := cfg.Strategy; s != nil && !cfg.Observe {
		info.StrategyID = s.ID.String()
	} else if len(overrideInfos) == 0 {
		// Общей стратегии нет и переопределений нет — применять нечего.
		info.StrategyApplies = false
	}
	announceInterception(ctx, info, jsonOut, cfg.ControlTargets)

	// Serve блокирует до отмены контекста. Отмена — штатное завершение, а не
	// ошибка, поэтому её наверх не отдаём.
	if err := engine.Run(ctx); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}

func startInboundObserver(ctx context.Context, engine *intercept.Engine, logger *slog.Logger, diag *connDiag) func() {
	return startUnifiedInboundObserver(ctx, engine, nil, logger, diag)
}

// controlTargetsHealthy строит проверку связности для killswitch: достижима ли
// хотя бы одна контрольная цель. Переиспользует замер связности doctor
// (measureReach), чтобы правило «что считать живым» было одним на весь движок.
func controlTargetsHealthy(targets []string) intercept.HealthCheck {
	return func(ctx context.Context) bool {
		var d net.Dialer
		return checkControlTargets(ctx, d.DialContext, targets)
	}
}

func checkControlTargets(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), targets []string) bool {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan bool, len(targets))
	for _, target := range targets {
		go func() {
			results <- measureReach(ctx, dial, []string{target}, controlReachTimeout)[0].Reachable
		}()
	}
	for range targets {
		select {
		case <-ctx.Done():
			return false
		case reachable := <-results:
			if reachable {
				return ctx.Err() == nil
			}
		}
	}
	return false
}

// emitInterceptInfo печатает описание запуска перехвата.
func emitInterceptInfo(w *os.File, info interceptInfo, jsonOut bool) {
	if jsonOut {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(info)
		return
	}
	fmt.Fprintf(w, "режим: %s\n", info.Mode)
	fmt.Fprintf(w, "фильтр: %s\n", info.Filter)
	fmt.Fprintf(w, "наблюдение: %t\n", info.Observe)
	if len(info.Domains) > 0 {
		fmt.Fprintf(w, "радиус: %s\n", strings.Join(info.Domains, ", "))
	} else {
		fmt.Fprintln(w, "радиус: пуст")
	}
	switch info.QUICMode {
	case "desync":
		fmt.Fprintln(w, "QUIC: десинк к радиусу (обход без блокировки)")
	case "block":
		fmt.Fprintln(w, "QUIC: блокируется к радиусу (откат на TCP)")
	default:
		fmt.Fprintln(w, "QUIC: не трогается")
	}
	switch {
	case info.Auto:
		fmt.Fprintln(w, "стратегия: авто-подбор из портфеля")
	case info.StrategyID == "" && len(info.Overrides) == 0 && info.IPList > 0:
		fmt.Fprintln(w, "стратегия: только свой список IP")
	case info.StrategyID == "" && len(info.Overrides) == 0:
		fmt.Fprintln(w, "стратегия: нет (прозрачный перехват)")
	case !info.StrategyApplies:
		fmt.Fprintf(w, "стратегия: %s — НЕ применяется (радиус пуст)\n", info.StrategyID)
	case info.StrategyID == "":
		fmt.Fprintln(w, "стратегия: только переопределения по группам (общая не задана)")
	default:
		fmt.Fprintf(w, "стратегия (запасная для всего радиуса): %s\n", info.StrategyID)
	}
	for _, o := range info.Overrides {
		fmt.Fprintf(w, "  группа %s → %s\n", o.Group, o.StrategyID)
	}
	if info.IPList > 0 {
		fmt.Fprintf(w, "свой список IP: %d записей — обход по адресу назначения\n", info.IPList)
	}
	if info.TelegramBypassProfile != "" {
		fmt.Fprintf(w, "Telegram DPI: авто-профиль %s\n", info.TelegramBypassProfile)
	}
}
