package main

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/fitting-1c/evasion-ui/internal/netcheck"
)

// Сторож исправности обхода: раз в healthInterval, пока обход включён,
// проверяет Discord, YouTube и прокси Telegram. Если сервис не работает
// дольше healthPersist, а обычный интернет при этом есть, уходит отчёт
// reportKindBypassBroken с журналом — разработчик видит «бесконечное
// подключение» без просьб к пользователю. Сервис, к которому живой трафик
// идёт удачно, сбоем не считается. Правила — в health_rules.go.

// Контрольные сайты не блокируются: если не отвечают и они, пропал интернет.
var healthControls = []netcheck.Endpoint{
	{ID: "control-ya", Name: "Контроль · ya.ru", Host: "ya.ru", Path: "/"},
	{ID: "control-vk", Name: "Контроль · vk.com", Host: "vk.com", Path: "/"},
}

func (a *App) watchHealth(ctx context.Context) {
	var (
		tracker   healthTracker
		runningAt time.Time
		lastTG    *telegramCounters
		lastCalls *reportTelegramCalls
		lastLive  map[string]liveCount
	)
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	var next time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if a.reports == nil || !a.reports.state().Enabled {
			continue
		}
		now := time.Now()
		if a.engine.snapshot().Phase != phaseRunning {
			runningAt, lastTG, lastCalls, lastLive, next = time.Time{}, nil, nil, nil, time.Time{}
			tracker.reset()
			continue
		}
		if runningAt.IsZero() {
			runningAt = now
			next = now.Add(healthWarmup)
		}
		if now.Before(next) {
			continue
		}
		next = now.Add(healthInterval)

		if a.youTubeHealth().Phase == "mobile_allowlist" {
			tracker.reset()
			continue
		}
		sample := a.healthSample(ctx, &lastTG, &lastCalls)
		if ctx.Err() != nil || a.engine.snapshot().Phase != phaseRunning {
			continue
		}
		if a.youTubeHealth().Phase == "mobile_allowlist" {
			tracker.reset()
			continue
		}
		live := liveCounts(dataDir())
		quietLiveServices(sample.Failing, lastLive, live)
		lastLive = live
		broken := tracker.observe(sample, healthPersist)
		if len(broken) == 0 {
			continue
		}
		head := tracker.healthDetails(broken)
		// Свежая полная диагностика попадёт в «отчёт без секретов».
		a.refreshReportDiagnostics()
		a.autoReportDetails(reportKindBypassBroken, healthSummary(broken, healthPersist, tracker.confirmed), "", head)
		// Об этой поломке уже сообщили: следующий отчёт — только если она
		// продержится ещё healthPersist (антиспам клиента и сервера склеит повторы).
		tracker.reset()
	}
}

// healthSample проверяет сервисы один раз.
func (a *App) healthSample(ctx context.Context, lastTG **telegramCounters, lastCalls **reportTelegramCalls) healthSample {
	s := healthSample{At: time.Now(), Failing: map[string]string{}, Confirmed: map[string]bool{}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	fail := func(id, detail string, confirmed bool) {
		mu.Lock()
		s.Failing[id] = detail
		s.Confirmed[id] = confirmed
		mu.Unlock()
	}
	for _, ep := range healthControls {
		wg.Add(1)
		go func(ep netcheck.Endpoint) {
			defer wg.Done()
			if healthCheckFailed(netcheck.Check(ctx, ep)) == "" {
				mu.Lock()
				s.Network = true
				mu.Unlock()
			}
		}(ep)
	}
	for _, ep := range []netcheck.Endpoint{netcheck.DiscordAPI, netcheck.DiscordGateway, netcheck.DiscordCDN, netcheck.InstagramWeb, netcheck.ThreadsWeb} {
		wg.Add(1)
		go func(ep netcheck.Endpoint) {
			defer wg.Done()
			result := a.healthCheck(ctx, ep)
			if detail := healthCheckFailed(result); detail != "" {
				mu.Lock()
				s.Failing[ep.ID] = detail
				mu.Unlock()
			}
		}(ep)
	}
	wg.Wait()

	// YouTube: движок сам проверяет видеосервер; «unavailable» значит, что ни
	// один проверенный способ не помог. Если за последние youtubeHealthyGrace
	// проверки проходили, состояние лишь мигает — это не поломка.
	if yt := a.youTubeHealth(); yt.Phase == "unavailable" && !youTubeRecentlyHealthy(yt, s.At) {
		s.Failing["youtube"] = "проверенные способы обхода не помогли (phase=unavailable, профиль " + yt.Profile + ", маршрут " + yt.Route + ")"
	}

	// Discord · двусторонний голос: только при явном сбое активного потока
	// или туннеля WARP; отсутствие активного звонка (unknown) сбоем не считается.
	engine := a.engine.snapshot()
	if engine.Phase == phaseRunning {
		warpOff := false
		for _, id := range engine.Options.servicesOff() {
			if id == "voice-warp" || id == "discord" {
				warpOff = true
			}
		}
		if status, detail := voiceVerdict(true, warpOff, a.engine.logHistory()); status == "fail" {
			fail("discord-voice", detail, strings.HasPrefix(detail, "Клиент шлёт голос"))
		}
		if status, detail := telegramCallsDeltaVerdict(*lastCalls, engine.telegramCalls, s.At); status == "fail" {
			fail("telegram-calls", detail, true)
		}
		if engine.telegramCalls != nil {
			cp := *engine.telegramCalls
			*lastCalls = &cp
		} else {
			*lastCalls = nil
		}
	} else {
		*lastCalls = nil
	}

	// Telegram: клиент подключается к прокси, а данных нет.
	if tg := a.GetTelegramState(); tg.Running {
		cur := telegramCounters{Connections: tg.Connections, BytesDown: tg.BytesDown, Failures: tg.Failures}
		if *lastTG != nil && telegramStuck(**lastTG, cur) {
			detail := "клиент подключается к прокси, данных нет (phase=" + tg.Phase
			if tg.Error != "" {
				detail += ", ошибка: " + tg.Error
			}
			fail("telegram", detail+")", true)
		}
		*lastTG = &cur
	} else {
		*lastTG = nil
	}
	return s
}

// healthCheck проверяет сервис. Шлюз событий Discord — тем же путём, что
// Discord.exe: через локальный прокси, который уводит недоступный напрямую
// узел в WARP, так что прямой путь о работе клиента не говорит.
func (a *App) healthCheck(ctx context.Context, ep netcheck.Endpoint) netcheck.Result {
	if ep.ID != netcheck.DiscordGateway.ID && ep.ID != netcheck.DiscordCDN.ID {
		return netcheck.Check(ctx, ep)
	}
	proxy, _ := a.engine.discordProxyAddress()
	return clientRouteCheck(ctx, ep, func(ctx context.Context, target string) (netcheck.ProxyRoute, error) {
		return discordClientRoute(ctx, proxy, target)
	}, netcheck.Check)
}

// clientRouteCheck проверяет узел путём клиента Discord, а если путь не
// определить (Discord не запущен), — прямым.
func clientRouteCheck(ctx context.Context, ep netcheck.Endpoint, route func(context.Context, string) (netcheck.ProxyRoute, error), direct func(context.Context, netcheck.Endpoint) netcheck.Result) netcheck.Result {
	if r := netcheck.CheckDiscordClient(ctx, ep, route); r.Route != netcheck.RouteUnknown {
		return r
	}
	return direct(ctx, ep)
}

func healthCheckFailed(r netcheck.Result) string {
	if len(r.Steps) == 0 || r.Route == netcheck.RouteUnknown {
		return ""
	}
	last := r.Steps[len(r.Steps)-1]
	blocked := last.HTTPStatus == 403 || last.HTTPStatus == 451 || last.Code == "http_403" || last.Code == "http_451"
	if !blocked && (r.Status != "fail" || strings.HasPrefix(last.Code, "http_")) {
		return ""
	}
	detail := strings.ToUpper(last.ID) + ": " + last.Code + " — " + last.Detail
	if r.Route == netcheck.RouteDirect && r.ConfiguredRoute == netcheck.RouteSystemProxy {
		detail += " (прямая проверка; в системе задан чужой прокси)"
	} else if r.Route != "" {
		detail += " (маршрут: " + r.Route + ")"
	}
	return detail
}

// youtubeHealthyGrace — сколько после последней успешной проверки YouTube
// «unavailable» не считается поломкой.
const youtubeHealthyGrace = 2 * time.Minute

func youTubeRecentlyHealthy(yt YouTubeHealthView, now time.Time) bool {
	at, err := time.Parse(time.RFC3339Nano, yt.HealthyAt)
	return err == nil && now.Sub(at) < youtubeHealthyGrace && !at.After(now.Add(time.Minute))
}
