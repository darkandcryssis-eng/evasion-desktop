package main

import (
	"context"
	"fmt"
	"log/slog"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/internal/config"
	"github.com/fitting-1c/evasion/internal/control"
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/flow"
	"github.com/fitting-1c/evasion/internal/intercept"
	"github.com/fitting-1c/evasion/internal/iplist"
	"github.com/fitting-1c/evasion/internal/packetexec"
	"github.com/fitting-1c/evasion/internal/policy"
	"github.com/fitting-1c/evasion/internal/proxy"
	"github.com/fitting-1c/evasion/internal/safego"
	"github.com/fitting-1c/evasion/internal/sandbox"
	"github.com/fitting-1c/evasion/internal/store"
	"github.com/fitting-1c/evasion/internal/strategy"
	"github.com/fitting-1c/evasion/internal/telegramtune"
	"github.com/fitting-1c/evasion/internal/vantage"
	"github.com/fitting-1c/evasion/internal/windivert"
)

// interceptReplan — период пересчёта снимка контуром в режиме перехвата.
//
// Короче минуты проводного пути: песочница поставляет наблюдения часто, и
// реакция на них не должна ждать целую минуту. Выдержку смены (MinDwell) это не
// трогает — она своя и живёт в конфиге автопилота.
const interceptReplan = 30 * time.Second

// runInterceptAuto собирает автопилот v2: продуктовый контур перехвата плюс
// песочница на выделенных портах. Отбор ведёт control по исходам песочницы,
// применяет policy к продуктовому трафику. Так подбор идёт фоновым A/B, не
// трогая пользовательские соединения (5.2) — то, чего не умел автопилот v1.
//
// Это единственная часть этапа 1 с реальным живым прогоном: два дескриптора
// WinDivert и их взаимодействие в бою проверяются только на машине владельца.
// На не-Windows windivert.Open возвращает ошибку (стаб), и команда честно
// откажет.
func runInterceptAuto(ctx context.Context, cfg *config.Config, domainSet *config.DomainSet, logger *slog.Logger, jsonOut, search bool, voice voiceMode, discordListen string, discordForce bool, ipListPath string, discordTrace *discordPacketTrace) error {
	if len(cfg.ProbeTargets) == 0 {
		return fmt.Errorf("для --auto нужны probe_targets в конфиге: на них песочница подбирает стратегию")
	}
	if _, err := exec.LookPath("curl"); err != nil {
		return fmt.Errorf("--auto мерит внешним curl, но он не найден в PATH: %w", err)
	}
	cands, err := starterCandidates()
	if err != nil {
		return err
	}

	// --auto держит два дескриптора WinDivert на непересекающихся фильтрах.
	// Используем составной фильтр как ID замка, чтобы два --auto параллельно
	// отказывали, а один --auto + ручной --mode intercept на другом фильтре
	// (вдруг) не блокировали друг друга.
	lock, err := acquireEngineLock("auto:" + interceptFilter)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()

	// Журнал наблюдений: до этой правки путь --auto его не открывал, и исходы
	// проб песочницы жили только в памяти — поэтому каждый перезапуск --auto
	// обнулял прогресс (владелец на этом терял найденную стратегию). Теперь
	// пробы песочницы пишутся в журнал (ниже), а старт их оттуда восстанавливает
	// тёплым стартом.
	arch, err := openArchive(ctx, cfg, defaultStateDir, logger)
	if err != nil {
		return err
	}
	defer func() {
		if err := arch.close(); err != nil {
			logger.Error("журнал наблюдений закрыт с ошибкой", "ошибка", err)
		}
	}()

	// Точка наблюдения: метка из конфига плюс отпечаток интерфейсов (6.2).
	// Ошибка перечисления интерфейсов не повод не работать — метка остаётся.
	van, err := vantage.Detect(cfg.Vantage, vantage.SystemInterfaces())
	if err != nil {
		logger.Warn("точка наблюдения определена частично", "ошибка", err)
	}

	// Тёплый старт: восстановить оценки из журнала прошлых запусков, чтобы
	// подбор продолжился, а не начался заново. Окно — срок доверия к оценкам
	// (5.9): устаревшее не воскрешаем.
	warmup := arch.warmup(ctx, van.ID, cfg.Autopilot.EstimatesStaleAfter, logger)

	// Горячая таблица продуктового пути: в неё контур публикует снимок, из неё
	// продуктовый движок выбирает стратегию по SNI/радиусу.
	hot := policy.NewTable()
	var productProvider proxy.StrategyProvider = hot
	ipListEntries := 0
	if ipListPath != "" {
		ips, err := iplist.Load(ipListPath)
		if err != nil {
			return fmt.Errorf("список IP %s: %w", ipListPath, err)
		}
		if n := ips.Len(); n > 0 && !cfg.Observe {
			ipListEntries = n
			productProvider, err = newIPListProvider(productProvider, ips)
			if err != nil {
				return err
			}
			logger.Info("свой список IP подключён", "записей", ipListEntries)
			if stop := startIPListDesync(ctx, ips, logger); stop != nil {
				defer stop()
			}
		}
	}
	var tgBypass *telegramtune.Provider
	if !cfg.Observe {
		tgBypass, err = telegramtune.NewProvider(productProvider)
		if err != nil {
			return err
		}
		tgBypass.SetOnAdvance(func(fromName, toName string, fromID, toID core.StrategyID, sni string) {
			logger.Info("Telegram DPI: автоподбор стратегии", "было", fromName, "стало", toName, "sni", sni, "from_id", fromID, "to_id", toID)
		})
		stopTelegramRotation := startTelegramRotationPersistence(tgBypass, logger)
		defer stopTelegramRotation()
		productProvider = tgBypass
	}

	// Портфель — стартовые кандидаты как candidate. Действующей стратегии нет:
	// на старте обвал (прозрачный пропуск, тревога), пока песочница не наберёт
	// доказательств и бандит не поднимет кандидата по лестнице candidate →
	// testing → active (5.1, 5.8). Это и есть разница с v1: кандидат получает
	// первые доказательства на выделенных соединениях, а не на трафике
	// пользователя.
	portfolio := control.Portfolio{}
	for _, c := range cands {
		portfolio[c.Strategy.ID] = control.Holding{Strategy: c.Strategy, Status: core.StatusCandidate}
	}

	// Покрытие по группам: не всякий домен радиуса зондируется (googlevideo.com
	// по своему имени не разрешается). Контур решает по представителю группы,
	// которого есть чем прозондировать, а снимок разворачивает решение на все
	// домены группы. Без этого недообследованные домены (ytimg.com,
	// googlevideo.com) оставались бы голыми, и у ютуба грузился бы только текст.
	reps, coverage := sandboxCoverage(cfg.Groups, domainSet.Domains(), cfg.ProbeTargets)
	if len(reps) == 0 {
		return fmt.Errorf("ни одна группа радиуса не покрыта probe_targets: подбирать не на чем")
	}

	engine, err := control.New(control.Options{
		Vantage:    van.ID,
		Targets:    reps,
		Coverage:   coverage,
		Portfolio:  portfolio,
		Warmup:     warmup,
		Control:    cfg.Autopilot.Control(),
		Scoring:    cfg.Autopilot.Scoring(),
		Table:      hot,
		Interval:   interceptReplan,
		Logger:     logger,
		StatusPath: filepath.Join(defaultStateDir, statusFileName),
	})
	if err != nil {
		return err
	}
	// Контур — в своей горутине. Ждём первый снимок прежде, чем продуктовый
	// движок встанет на перехват: иначе первые соединения прошли бы без
	// стратегии по гонке, а не по решению.
	ctlCtx, ctlCancel := context.WithCancel(ctx)
	ctlDone := make(chan struct{})
	go func() { defer close(ctlDone); _ = engine.Run(ctlCtx) }()
	defer func() { ctlCancel(); <-ctlDone }()
	if err := engine.Ready(ctlCtx); err != nil {
		return fmt.Errorf("контур управления не успел опубликовать первый снимок: %w", err)
	}

	// Песочница в режиме оценки по требованию: что мерить, решает контур через
	// ProbeItems, а не фиксированный список. Так песочница сама подхватывает
	// любого кандидата, которого контур добавил в портфель (в том числе находки
	// генератора), не перечисляя их здесь, и не гоняет лишнего при растущем
	// портфеле (5.8). Исходы кормятся контуру напрямую (ниже), поэтому ни
	// портфель, ни приёмник песочнице не нужны.
	sbCfg := sandbox.DefaultConfig()
	sb, err := sandbox.New(sandbox.Options{
		Config:  sbCfg,
		Targets: cfg.ProbeTargets,
		Prober:  curlProber{timeout: sandboxProbeTimeout},
		Logger:  logger,
	})
	if err != nil {
		return err
	}

	// Перевод «цель радиуса → имя для пробы»: контур называет цель радиуса
	// (youtube.com), а ходить надо разрешимым именем (www.youtube.com).
	targetHosts := make(map[string]string, len(reps))
	for _, host := range cfg.ProbeTargets {
		for _, rep := range reps {
			if matchHost(host, rep) {
				targetHosts[rep] = host
				break
			}
		}
	}

	// Два дескриптора WinDivert по непересекающимся предикатам порта (5.2):
	// продуктовый — порт вне диапазона песочницы, песочный — внутри. Ни один
	// пакет не матчит оба, поэтому десинк не накладывается дважды.
	prodPred, sandPred := sbCfg.PortPredicates()
	prodFilter := interceptFilter + " and " + prodPred
	sandFilter := interceptFilter + " and " + sandPred

	hProd, err := windivert.Open(prodFilter)
	if err != nil {
		return err
	}
	defer hProd.Close()
	hSand, err := windivert.Open(sandFilter)
	if err != nil {
		return err
	}
	closeSandbox := sync.OnceFunc(func() { _ = hSand.Close() })
	defer closeSandbox()
	sendYouTube, closeYouTubeSender := openYouTubePacketSender(logger)
	defer closeYouTubeSender()

	// Раздельные таблицы потоков (5.2): кандидат из песочницы не попадает в
	// продуктовую. Это падает из конструкции — у каждого движка своя таблица.
	// Блокировка QUIC к радиусу (3.3): иначе подобранная для TCP стратегия не
	// помогает — приложение уходит в QUIC мимо обхода, и цель «не лечится».
	// Отдельный дескриптор UDP/443, свой цикл; на связность продуктового пути
	// не влияет (роняет только QUIC радиуса). Поднимаем до продуктового движка:
	// её трекер QUIC-only вешается на движок наблюдателем TCP-откатов.
	quicStop, quicTracker, quicOn, err := startQUICBlock(ctx, cfg, domainSet, defaultStateDir, logger)
	if err != nil {
		return err
	}
	defer quicStop()

	// Либо десинк голоса, либо (в режиме диагностики) сканер UDP. Сканер идёт по
	// портам кроме 443 — там свой дескриптор QUIC, и два на одних пакетах
	// конфликтовали бы; 74-байтные пакеты на 443 считает сама петля QUIC.
	if voice.probe {
		scanStop, err := startUDPScan(ctx, udpScanFilterNo443, logger)
		if err != nil {
			return err
		}
		defer scanStop()
	} else {
		voiceStop, _, err := startVoiceDesync(ctx, voice, cfg.Observe, logger)
		if err != nil {
			return err
		}
		defer voiceStop()
	}
	if stop := discordTrace.start(ctx, openDiscordPacketTrace); stop != nil {
		defer stop()
	}

	// Диагностика SNI радиуса — та же, что в пути без автопилота. Подключаем
	// после создания контура, через композицию с хуком QUIC-трекера.
	sniTrack := newSNITracker(domainSet, logger)

	// Journal событий и rtctrack — та же логика, что в простом runIntercept:
	// открываются по возможности, вешаются только на продуктовый движок.
	eventsWriter, _ := openEventsWriter(logger)
	defer closeEventsWriter(eventsWriter, logger)
	rtcTracker, rtcSaver := openRTCTracker(logger)
	defer rtcSaver.Stop()
	blocklist := &rtcBlocklist{}
	liveObs := &liveObserver{events: eventsWriter, rtc: rtcTracker}
	// Та же активная блокировка плохих RTC-SNI.
	go startBlocklistRefresher(ctx, blocklist, rtcTracker, logger)

	prodEngine, err := intercept.New(intercept.Options{
		Source:                hProd,
		Sink:                  hProd,
		DesyncSink:            sendYouTube,
		Flows:                 flow.NewTable(flowCapacity, flowTTL, intercept.TLSHelloDetector),
		Provider:              productProvider,
		IncludePacketMetadata: true,
		Exec:                  packetexec.New(),
		Parse:                 intercept.TLSHelloParser,
		Logger:                logger,
		OnClientHello:         composeHooks(sniTrack.Observe, quicClientHelloHook(quicTracker)),
		// Пассивный сигнал срыва (5.10): повтор ClientHello на живом трафике —
		// бесплатный признак, что стратегия на этой цели загибается. Вешается
		// только на продуктовый движок: трафик песочницы синтетический.
		OnPassive: passiveObserver(engine, arch.writer, van.ID, logger),
		Observer:  liveObs,
		Blocklist: blocklist,
	})
	if err != nil {
		return err
	}
	bgCtx, stopBackground := context.WithCancel(ctx)
	defer stopBackground()
	sandSource := sandboxCaptureSource{Handle: hSand, onError: func(err error) {
		if bgCtx.Err() == nil {
			stopBackground()
			logger.Warn("перехват песочницы остановлен; фоновые пробы отключены", "ошибка", err)
		}
	}}
	sandEngine, err := intercept.New(intercept.Options{
		Source:     sandSource,
		Sink:       hSand,
		DesyncSink: sendYouTube,
		Flows:      flow.NewTable(flowCapacity, flowTTL, intercept.TLSHelloDetector),
		Provider:   sb.Provider(),
		Exec:       packetexec.New(),
		Parse:      intercept.TLSHelloParser,
		Logger:     logger,
	})
	if err != nil {
		return err
	}

	// killswitch — только на продуктовом пути: песочница на связность
	// пользователя не влияет, а её сбой не должен глушить продуктив (5.2).
	if len(cfg.ControlTargets) > 0 {
		go prodEngine.Guard(ctx, controlTargetsHealthy(cfg.ControlTargets), ksInterval, ksFailThreshold)
	} else {
		logger.Warn("контрольные цели не заданы: killswitch по связности отключён")
	}

	// Фоновые горутины —  через safego.Group: панику гасим, перехват переводим
	// в прозрачный режим, продолжаем жить. На выходе — Wait, чтобы main не
	// возвращал управление до остановки всех фоновых работ (инвариант 1.3).
	bg := safego.NewGroup(logger, func(name string, _ any, _ []byte) {
		// Любая фоновая паника = движок не доверяет своему состоянию: оба
		// пути переводим в прозрачный, чтобы не десинкать на кусках.
		prodEngine.SetTransparent(true)
		sandEngine.SetTransparent(true)
		logger.Error("фоновая горутина упала с паникой — поднят прозрачный режим обоих контуров",
			"горутина", name)
	})
	defer func() {
		stopBackground()
		bg.Wait()
	}()

	// Песочный цикл перехвата и оркестратор проб — в своих горутинах. Их сбой
	// не трогает продуктовый цикл (5.2).
	bg.Go("sandbox-engine", func() {
		defer closeSandbox()
		defer stopBackground()
		_ = sandEngine.Run(bgCtx)
	})
	bg.Go("sandbox-probes", func() { runSandboxProbes(bgCtx, engine, sb, targetHosts, arch.writer, van.ID, logger) })

	// Фоновый генератор (5.6): по --search ищет новые стратегии в той же
	// песочнице и пополняет портфель кандидатами. Засев — стартовый портфель.
	// Находки проходят ту же лестницу (контур добудет им доказательства через
	// ProbeItems и повысит только по порогу 5.5), к трафику напрямую они не
	// прикасаются (1.4 п. 6).
	if search {
		known := make([]*strategy.Strategy, 0, len(cands))
		for _, c := range cands {
			known = append(known, c.Strategy)
		}
		// Версия IP IPv4: на нём идёт основной трафик, и это не плодит мёртвых
		// IPv6-правок (как у search по умолчанию). Генератор не заводит своих
		// проб — читает оценки этого же контура и отдаёт потомков в портфель.
		bg.Go("background-search", func() {
			runBackgroundSearch(bgCtx, engine, packetexec.New().Capabilities(), known, 4, logger)
		})
	}

	tgProfile := ""
	if tgBypass != nil {
		tgProfile, _ = tgBypass.ActiveProfile()
	}
	info := interceptInfo{
		Mode:                  "intercept",
		Filter:                prodFilter,
		Observe:               cfg.Observe,
		Domains:               domainSet.Domains(),
		Auto:                  true,
		QUICBlock:             quicOn && cfg.QUICMode == config.QUICBlock,
		QUICMode:              quicModeLabel(cfg.QUICMode, quicOn),
		StrategyApplies:       !domainSet.Empty(),
		IPList:                ipListEntries,
		DiscordProxy:          discordListen,
		DiscordProxyForce:     discordForce,
		TelegramBypassProfile: tgProfile,
	}
	announceInterception(ctx, info, jsonOut, cfg.ControlTargets)

	// Продуктовый цикл блокирует до отмены контекста. Отмена — штатное
	// завершение, а не ошибка.
	if err := prodEngine.Run(ctx); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}

// sandboxCoverage распределяет радиус по группам и выбирает представителя
// каждой группы — домен, которому соответствует какой-либо probe_target.
//
// Возвращает список представителей (цели контура) и карту «представитель →
// домены его группы в радиусе» (покрытие для разворота решений). Группа без
// probe_target пропускается: её домены прозондировать нечем, подбирать на них
// не на чем, и притворяться, что они покрыты, нельзя (их обход просто не
// работает, и это честнее, чем молча отдать им чужую непроверенную стратегию).
func sandboxCoverage(groups map[string][]string, radius, probeTargets []string) (reps []string, coverage map[string][]string) {
	inRadius := make(map[string]bool, len(radius))
	for _, d := range radius {
		inRadius[d] = true
	}
	coverage = map[string][]string{}
	for _, group := range groups {
		domains := make([]string, 0, len(group))
		for _, d := range group {
			if inRadius[d] {
				domains = append(domains, d)
			}
		}
		if len(domains) == 0 {
			continue
		}
		// Представитель — домен группы, в который попадает какой-то probe_target.
		rep := ""
		for _, pt := range probeTargets {
			for _, d := range domains {
				if matchHost(pt, d) {
					rep = d
					break
				}
			}
			if rep != "" {
				break
			}
		}
		if rep == "" {
			continue
		}
		coverage[rep] = domains
		reps = append(reps, rep)
	}
	return reps, coverage
}

// Параметры оркестратора проб песочницы. В конфиг не вынесены: второго
// потребителя нет, значения консервативны.
const (
	// sandboxProbesPerItem — сколько проб на пару «цель × стратегия» за круг.
	// Мало: порог 5.5 набирается за несколько кругов, а каждая проба — живое
	// соединение.
	sandboxProbesPerItem = 2
	// sandboxRoundPause — пауза между кругами проб. Короткая: это выделенные
	// соединения, трафик пользователя они не трогают, и прогрев должен идти
	// быстро. Известный компромисс — чаще интервала 5.7 (12 мин); при сильно
	// разросшемся портфеле стоит удлинить.
	sandboxRoundPause = 5 * time.Second
)

// runSandboxProbes ведёт пробы песочницы по заданию контура (ProbeItems), а не
// по фиксированному списку. Так песочница меряет ровно те пары, которым нужны
// доказательства, и сама подхватывает новых кандидатов портфеля (в том числе
// находки генератора). Исходы кормятся контуру напрямую.
//
// Это пакетный аналог probePlanner проб прокси: контур знает, кого проверять,
// песочница умеет ходить, сшивает их здесь — ни контур, ни sandbox друг о друге
// не знают (4.7 п. 4).
func runSandboxProbes(ctx context.Context, engine *control.Engine, sb *sandbox.Sandbox, targetHosts map[string]string, archive archiveSink, vantage core.VantageID, logger *slog.Logger) {
	for {
		if ctx.Err() != nil {
			return
		}
		items, err := engine.ProbeItems(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			logger.Warn("не удалось получить задание проб", "ошибка", err)
			if !sleepCtx(ctx, sandboxRoundPause) {
				return
			}
			continue
		}
		for _, it := range items {
			if ctx.Err() != nil {
				return
			}
			host := targetHosts[it.Target]
			if host == "" {
				// Имени для пробы нет — ходим к самой цели радиуса (хуже: может
				// не отвечать по своему имени, но это честнее, чем молчать).
				host = it.Target
			}
			su, to := sb.Evaluate(ctx, it.Strategy, host, sandboxProbesPerItem)
			if to == 0 {
				continue
			}
			// Каждую пробу отдаём контуру отдельным наблюдением: порог 5.5
			// считается в наблюдениях, и дробить исход на отдельные исходы
			// правильнее, чем усреднять.
			now := time.Now()
			for i := 0; i < to; i++ {
				outcome := core.OutcomeFail
				if i < su {
					outcome = core.OutcomeOK
				}
				engine.Observe(control.Observation{
					StrategyID: it.StrategyID,
					Baseline:   it.Baseline,
					Target:     it.Target,
					Outcome:    outcome,
					Source:     store.SourceProbe,
					At:         now,
				})

				// То же наблюдение — в журнал, чтобы перезапуск --auto не
				// обнулял прогресс (тёплый старт читает его обратно). Пустой
				// StrategyID у базовой линии журнал принимает как базовую линию
				// цели. Причина исхода не детализируется: curl-проба даёт только
				// код, и честнее оставить причину пустой, чем выдумать «reset».
				if archive == nil {
					continue
				}
				archive.Enqueue(store.Observation{
					At:              now,
					StrategyID:      it.StrategyID,
					Target:          it.Target,
					VantageID:       vantage,
					Phase:           core.PhaseFast,
					Outcome:         outcome,
					Source:          store.SourceProbe,
					StrategyApplied: !it.Baseline,
				})
			}
		}
		if !sleepCtx(ctx, sandboxRoundPause) {
			return
		}
	}
}

// passiveObserver сшивает пассивный сигнал перехвата с контуром и журналом
// (5.10). Повтор ClientHello на живом трафике означает, что первая попытка
// осталась без ответа, — стратегия на этой цели загибается. Кормим контур
// наблюдением с источником SourcePassive: его вес ниже активного (0.3), условия
// не контролируются, и серию провалов пассив намеренно не ведёт (это в scoring)
// — вывод делается по накоплению, а не по единичному событию.
//
// Ни контур, ни intercept друг о друге не знают: перевод — работа команды, тот
// же приём, что с исходами проб и соединений (4.7 п. 4).
func passiveObserver(engine *control.Engine, archive archiveSink, vantage core.VantageID, log *slog.Logger) func(intercept.PassiveEvent) {
	return func(ev intercept.PassiveEvent) {
		now := time.Now()
		engine.Observe(control.Observation{
			StrategyID: ev.StrategyID,
			Target:     ev.Target,
			Outcome:    core.OutcomeFail,
			Source:     store.SourcePassive,
			At:         now,
		})
		if archive != nil {
			archive.Enqueue(store.Observation{
				At:         now,
				StrategyID: ev.StrategyID,
				Target:     ev.Target,
				VantageID:  vantage,
				Phase:      core.PhaseFast,
				Outcome:    core.OutcomeFail,
				// Повтор = первая попытка без ответа: ближе всего таймаут.
				Reason:          core.ReasonTimeout,
				Source:          store.SourcePassive,
				StrategyApplied: true,
			})
		}
		log.Debug("пассивный сигнал: повтор ClientHello (срыв)",
			"sni", ev.SNI, "цель", ev.Target, "стратегия", ev.StrategyID.String())
	}
}

// sleepCtx ждёт d или отмену; false — контекст отменён.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}
