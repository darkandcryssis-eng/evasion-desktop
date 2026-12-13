package intercept

import (
	"context"
	"errors"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/desync"
	"github.com/fitting-1c/evasion/internal/flow"
	"github.com/fitting-1c/evasion/internal/packetexec"
	"github.com/fitting-1c/evasion/internal/strategy"
	"github.com/fitting-1c/evasion/internal/youtubetune"
)

// applySingle применяет стратегию к одиночному (уместившемуся или с именем в
// первом сегменте) ClientHello. hello — его байты, baseSeq — их seq в потоке.
// На отказе, если ещё ничего не отправлено, оригинал пропускается без изменений.
func (e *Engine) applySingle(ctx context.Context, pkt capture.Packet, hello []byte, baseSeq uint32, localPort uint16, flowID uint64) {
	sni, cuts, ok := e.parse(hello)
	if !ok {
		e.forward(pkt)
		return
	}
	fallback := func() { e.forward(pkt) }
	if e.execDesync(ctx, pkt, hello, cuts, baseSeq, sni, localPort, flowID, false, 0, fallback) {
		// Десинк не отправлен (вне радиуса, несобираемо, неисполнимо) — оригинал
		// пропускаем как есть.
		fallback()
	}
}

// applyAssembled применяет десинк к ClientHello, собранному из нескольких
// удержанных сегментов (act несёт склейку, её seq и границы сегментов).
//
// Сегменты до того, в котором имя НАЧИНАЕТСЯ, досылаются сырьём (DPI по ним
// имени не прочтёт), а сегмент с началом имени и всё за ним десинкуется как один
// кусок. Текущий пакет (последний сегмент) отдельно не пропускается — он входит
// в этот кусок. Благодаря удержанию до начала имени можно дотянуться даже когда
// имя расщеплено на границе сегментов.
func (e *Engine) applyAssembled(ctx context.Context, pkt capture.Packet, act flow.Action, localPort uint16, flowID uint64) {
	sni, cuts, ok := e.parse(act.Hello)
	if !ok {
		// Разбор склейки не удался (не должен при complete от детектора): не
		// теряем байты — досылаем всю склейку сырьём.
		e.emitHeldRange(ctx, pkt, act.Hello, act.BaseSeq, act.SegLens, 0, len(act.SegLens))
		return
	}

	// Приёмы, перекрывающие ВЕСЬ ClientHello cover-пакетом (tcp_overlap), нельзя
	// применять к одному хвосту от начала имени: cover длиной M перекрывает лишь
	// хвост, и если хвост короче M (а на многосегментном hello он почти всегда
	// короче 681-байтного cover'а), перекрытие невозможно — приём падает
	// (exec_failed), и настоящий ClientHello с открытым SNI уходит сырьём, после
	// чего TSPU рубит соединение. Это и ломало загрузку ресурсов GUI с
	// cdn.discordapp.com: крупные ClientHello Chrome приходят несколькими
	// сегментами.
	//
	// Для таких стратегий десинкуем ВЕСЬ собранный hello одним куском (как
	// одиночный ClientHello): длина L = полный hello (у Chrome это >681), cover
	// перекрывает его хвост, SNI скрыт. Признак «цельного» приёма — потребность в
	// CapTCPOverlap; прочие (fragment/split) работают по хвосту как прежде.
	pathLimit := e.pathSegmentLimit(pkt, localPort)
	sel := e.prov.Select(e.packetConnMeta(pkt, sni, localPort, len(act.Hello)))
	wholeSLD := strategyCutsSLD(sel.Strategy)
	if sel.Strategy != nil && (wholeSLD || strategy.RequiredCapabilities(sel.Strategy).Has(core.CapTCPOverlap)) {
		// Склейка длиннее любого исходного сегмента, а значит и MSS пути: одним
		// пакетом она в MTU не пролезет (у Chrome hello ~1800 байт), и настоящий
		// ClientHello терялся бы. Режем замену не крупнее самого большого
		// исходного сегмента и реального MSS пути.
		limit := 0
		for _, n := range act.SegLens {
			limit = max(limit, n)
		}
		if limit > pathLimit {
			limit = pathLimit
		}
		if !wholeSLD && limit < overlapMinSegment {
			// Мелкие исходные сегменты: последний кусок обязан вмещать cover
			// целиком, иначе сервер примет cover как данные.
			limit = max(limit, min(len(act.Hello), pathLimit))
		}
		fallback := func() {
			// Не отправлено (вне радиуса/неисполнимо) — досылаем всю склейку
			// сырьём по исходным границам сегментов, байты не теряем.
			e.emitHeldRange(ctx, pkt, act.Hello, act.BaseSeq, act.SegLens, 0, len(act.SegLens))
		}
		if e.execDesync(ctx, pkt, act.Hello, cuts, act.BaseSeq, sni, localPort, flowID, true, limit, fallback) {
			fallback()
		}
		return
	}

	sniOff, ok := cutOffsetOf(cuts, core.CutBeforeSNI)
	if !ok {
		// Нет точки начала имени — десинкать нечего по месту; досылаем сырьём.
		e.emitHeldRange(ctx, pkt, act.Hello, act.BaseSeq, act.SegLens, 0, len(act.SegLens))
		return
	}

	// Сегмент, в котором имя начинается, и его смещение в склейке.
	segK, segKoff := segmentAt(act.SegLens, sniOff)

	// Сегменты строго до него уходят сырьём по исходным границам.
	e.emitHeldRange(ctx, pkt, act.Hello, act.BaseSeq, act.SegLens, 0, segK)

	// Десинкуем кусок от начала этого сегмента. Смещения разрезов абсолютны в
	// склейке — переводим в координаты куска.
	span := act.Hello[segKoff:]
	limit := 0
	for _, n := range act.SegLens[segK:] {
		limit = max(limit, n)
	}
	shiftCuts(cuts, segKoff)
	fallback := func() {
		// Десинк не отправлен — досылаем кусок сырьём по исходным границам
		// сегментов (не одним пакетом сверх MTU).
		e.emitHeldRange(ctx, pkt, act.Hello, act.BaseSeq, act.SegLens, segK, len(act.SegLens))
	}
	if e.execDesync(ctx, pkt, span, cuts, act.BaseSeq+uint32(segKoff), sni, localPort, flowID, true, min(limit, pathLimit), fallback) {
		fallback()
	}
}

// execDesync выбирает стратегию по имени и применяет её к payload, собирая пакеты
// из шаблона tmpl с базовым номером последовательности baseSeq. Возвращает
// forwardRaw=true, если десинк отправлен НЕ был и вызывающий должен пропустить
// нагрузку сырьём; false — если замена отправлена (или начата) и слать оригинал
// нельзя.
func strategyCutsSLD(s *strategy.Strategy) bool {
	if s == nil {
		return false
	}
	var uses func(*strategy.Action) bool
	uses = func(a *strategy.Action) bool {
		if a == nil {
			return false
		}
		switch p := a.Params.(type) {
		case *strategy.FragmentParams:
			if p.At == core.CutInsideSLD {
				return true
			}
		case *strategy.HostFakeSplitParams:
			return true
		case *strategy.MultiSplitParams:
			for _, ck := range p.Cuts {
				if ck == core.CutInsideSLD || ck == core.CutBeforeSNI || ck == core.CutAfterSNI {
					return true
				}
			}
		}
		return uses(a.Left) || uses(a.Right)
	}
	for _, r := range s.Rules {
		if uses(r.Action) {
			return true
		}
	}
	return false
}

func (e *Engine) execDesync(ctx context.Context, tmpl capture.Packet, payload []byte, cuts []core.CutPoint, baseSeq uint32, sni string, localPort uint16, flowID uint64, assembled bool, segmentLimit int, fallback func()) (forwardRaw bool) {
	report := func(id core.StrategyID, outcome string) {
		if e.onHelloDecision != nil {
			e.onHelloDecision(tmpl, sni, id, outcome)
		}
	}
	// Наблюдатель QUIC-only: факт TCP ClientHello по имени — признак того, что
	// приложение на TCP работает (откат после блокировки QUIC состоялся).
	// Зовётся ВСЕГДА, до выбора стратегии: трекер сам игнорирует имена, к
	// которым QUIC не блокировался. onCH — дешёвый hook без аллокаций.
	if e.onCH != nil {
		e.onCH(sni)
	}
	if e.onCHAddr != nil {
		if dk, ok := desyncKeyForPacket(tmpl); ok {
			e.onCHAddr(sni, dk.remote)
		}
	}

	// Blocklist: SNI, которые автопилот признал бесполезными для десинка
	// (повторные провалы). Пропускаем сырьём, DPI увидит SNI → RST → Discord
	// моментально следующий сервер (вместо TCP RTO backoff'а).
	if e.block != nil && e.block.Contains(sni) {
		report("", "blocklisted")
		if e.obs != nil {
			var zero core.StrategyID
			e.obs.OnStrategyFailed(flowID, sni, zero, "blocklisted")
		}
		return true
	}

	sel := e.prov.Select(e.packetConnMeta(tmpl, sni, localPort, len(payload)))
	if sel.Strategy == nil {
		report("", "no_strategy")
		// Вне радиуса поражения — пропускаем прозрачно и МОЛЧА. В events не
		// пишем: такое соединение не несёт сигнала о работе движка (мы его не
		// трогаем), а на нагруженной машине (сотни посторонних ClientHello в
		// секунду при открытии ленты VK/YouTube) каждое событие — это map-
		// аллокация в hot path. GC-давление от шумных событий способно
		// задержать перехват и выглядеть как «движок ломает VK/YouTube»,
		// хотя пакеты не меняются. Для диагностики достаточно периодических
		// сводок snitracker («SNI радиуса топ=...»).
		e.rememberPlain(tmpl, sni)
		return true
	}

	// Наблюдатель жизненного цикла: распознан ClientHello (invariant 1.4).
	// Пишем ТОЛЬКО для in-radius SNI — то, по чему движок реально принимает
	// решения. Это и даёт корреляцию в events: один соединение = пара
	// client_hello.seen → strategy.applied|failed, без шума из out_of_radius.
	if e.obs != nil {
		e.obs.OnClientHelloSeen(flowID, sni, assembled)
	}

	pathLimit := e.pathSegmentLimit(tmpl, localPort)
	input := desync.Input{
		Direction:           core.DirectionOutbound,
		Payload:             payload,
		Ordinal:             1,
		IsClientHello:       true,
		Cuts:                cuts,
		RotateFakeTemplates: youtubetune.IsYouTube(sni),
	}
	if segmentLimit > 0 {
		input.FakePayloadLimit = min(segmentLimit, pathLimit)
	} else {
		input.FakePayloadLimit = min(len(payload), pathLimit)
	}
	delayPlan := e.async != nil && strategy.RequiredCapabilities(sel.Strategy).Has(core.CapDelay)
	if delayPlan {
		input.Payload = append([]byte(nil), input.Payload...)
		input.Cuts = append([]core.CutPoint(nil), input.Cuts...)
		tmpl = clonePacket(tmpl)
	}
	sink := e.sink
	if e.desyncSink != nil {
		if selected := e.desyncSink(sni); selected != nil {
			sink = selected
		}
	}
	conn, err := packetexec.NewConnAt(sink, input, tmpl, baseSeq)
	if err != nil {
		report(sel.ID, "conn_build_failed")
		// Штатный прозрачный откат, не ошибка: соединение проходит как есть.
		// Debug, а не Warn: при поиске (генератор) такие кандидаты часты, и на
		// Warn журнал залился бы — тот же довод, что у «стратегия применена».
		e.log.Debug("не удалось построить соединение исполнителя, пропуск без изменений",
			"sni", sni, "err", err)
		if e.obs != nil {
			e.obs.OnStrategyFailed(flowID, sni, sel.ID, "conn_build_failed")
		}
		return true
	}
	effectiveLimit := segmentLimit
	if effectiveLimit <= 0 {
		if len(payload) > pathLimit || strategyCutsSLD(sel.Strategy) {
			effectiveLimit = pathLimit
		}
	} else if effectiveLimit > pathLimit {
		effectiveLimit = pathLimit
	}
	conn.SetSegmentLimit(effectiveLimit)
	if strategy.RequiredCapabilities(sel.Strategy).Has(core.CapTCPOverlap) {
		// Cover перекрывает хвост и уходит первым. Сервер выбросит его, только
		// если настоящие байты поверх него придут одним сегментом по порядку;
		// при нарезке с головы граница попала бы внутрь cover, и он был бы
		// принят как данные. Поэтому полным делаем последний кусок.
		conn.SetSegmentTailAligned(true)
	}

	execute := func(execCtx context.Context) (error, bool, core.StrategyID) {
		execErr := e.exec.Execute(execCtx, sel.Strategy, conn)
		finalConn := conn
		appliedID := sel.ID
		if execErr != nil && e.shortHelloFallback && !conn.Sent() && errors.Is(execErr, desync.ErrCutUnavailable) &&
			strategy.RequiredCapabilities(sel.Strategy).Has(core.CapTCPOverlap) {
			// ClientHello не длиннее cover'а (клиент без постквантового обмена:
			// старый браузер, сторонний клиент) — перекрытие невозможно. Сырьём
			// такой hello ушёл бы с открытым SNI, поэтому режем его внутри имени.
			var buildErr error
			finalConn, buildErr = packetexec.NewConnAt(sink, input, tmpl, baseSeq)
			if buildErr != nil {
				return buildErr, false, ""
			}
			finalConn.SetSegmentLimit(effectiveLimit)
			execErr = e.exec.Execute(execCtx, shortHelloFallback, finalConn)
			appliedID = shortHelloFallbackID
		}
		return execErr, finalConn.Sent(), appliedID
	}

	finish := func(execErr error, sent bool, appliedID core.StrategyID) bool {
		if execErr != nil {
			if sent {
				report(sel.ID, "exec_partial")
				// Часть пакетов уже ушла: поток необратимо начат, пропускать
				// оригинал нельзя — он лёг бы поверх уже отправленного. Это
				// по-настоящему тревожный случай (полуотправленный поток), поэтому
				// остаётся Warn.
				e.log.Warn("исполнение прервано после отправки, оригинал не пропускаем",
					"strategy", sel.ID, "err", execErr)
				if e.obs != nil {
					e.obs.OnStrategyFailed(flowID, sni, sel.ID, "exec_partial")
				}
				return false
			}
			// Ничего не ушло: безопасно пропускаем оригинал как есть.
			report(sel.ID, "exec_failed")
			if e.obs != nil {
				e.obs.OnStrategyFailed(flowID, sni, sel.ID, "exec_failed")
			}
			e.log.Debug("стратегия не применена, пропуск без изменений",
				"strategy", sel.ID, "err", execErr)
			return true
		}

		if !sent {
			report(sel.ID, "no_packets_sent")
			return true
		}
		report(appliedID, "applied")
		if e.obs != nil {
			e.obs.OnStrategyApplied(flowID, sni, appliedID)
		}
		probeID := appliedID
		if appliedID != sel.ID {
			probeID = ""
		}
		if !e.recordProbeApplication(tmpl, localPort, probeID) {
			e.rememberDesync(tmpl, sni, sel.ID, appliedID, localPort)
		}
		e.log.Debug("стратегия применена", "sni", sni, "strategy", appliedID)
		return false
	}

	if delayPlan && e.async.start(flowID, func(execCtx context.Context) func() {
		execErr, sent, appliedID := execute(execCtx)
		return func() {
			if finish(execErr, sent, appliedID) {
				fallback()
			}
		}
	}) {
		return false
	}

	err, sent, appliedID := execute(ctx)
	return finish(err, sent, appliedID)
}

// rawPassthrough — стратегия без правил: BuildPlan разворачивает её в сквозной
// пропуск нагрузки. Нужна для досылки удержанных сегментов сырьём через того же
// исполнителя (единый путь сборки пакета, верные суммы).
var rawPassthrough = &strategy.Strategy{}

// shortHelloFallback — замена tcp_overlap для ClientHello, который не длиннее
// cover'а: разрез внутри имени, части в обратном порядке.
var shortHelloFallback, shortHelloFallbackID = func() (*strategy.Strategy, core.StrategyID) {
	s, err := strategy.Unmarshal([]byte(`{"rules":[{"direction":"outbound","trigger":{"match":"client_hello"},"action":{"kind":"fragment","params":{"proto":"tcp","at":"inside_sni","order":"reverse"},"left":{"kind":"send"},"right":{"kind":"send"}}}]}`), strategy.DefaultLimits())
	if err != nil {
		panic(err)
	}
	id, err := strategy.ComputeID(s)
	if err != nil {
		panic(err)
	}
	return s, id
}()

const (
	// safeSegment — нагрузка, которая проходит и там, где MSS пути меньше 1460.
	safeSegment = 1400
	// overlapMinSegment — нижняя граница куска для tcp_overlap: он должен быть
	// заведомо длиннее cover (самый длинный пресет — 681 байт).
	overlapMinSegment = 1200
)

// emitHeldRange досылает сырьём сегменты склейки с индексами [from, to) по их
// исходным границам (segLens), каждый отдельным пакетом с верным seq. Пакеты
// собираются из шаблона tmpl. Эмитит по границам, а не одним куском, чтобы не
// превысить MTU при длинном префиксе.
func (e *Engine) emitHeldRange(ctx context.Context, tmpl capture.Packet, buf []byte, baseSeq uint32, segLens []int, from, to int) {
	off := 0
	for i := 0; i < to && i < len(segLens); i++ {
		if i >= from {
			seg := buf[off : off+segLens[i]]
			e.emitRaw(ctx, tmpl, seg, baseSeq+uint32(off))
		}
		off += segLens[i]
	}
}

// emitRaw досылает один сегмент сырьём: нагрузка seg с номером последовательности
// seq, собранная из шаблона tmpl тем же исполнителем через сквозную стратегию.
func (e *Engine) emitRaw(ctx context.Context, tmpl capture.Packet, seg []byte, seq uint32) {
	input := desync.Input{Direction: core.DirectionOutbound, Payload: seg, Ordinal: 1, IsClientHello: true}
	conn, err := packetexec.NewConnAt(e.sink, input, tmpl, seq)
	if err != nil {
		e.log.Warn("не удалось собрать удержанный сегмент для досылки", "err", err)
		return
	}
	if err := e.exec.Execute(ctx, rawPassthrough, conn); err != nil {
		e.log.Warn("не удалось дослать удержанный сегмент", "err", err)
	}
}

// shiftCuts переводит абсолютные смещения точек разреза из координат склейки в
// координаты десинкуемого куска, вычитая его начальное смещение. Правит срез на
// месте: parse отдаёт его свежевыделенным на каждый вызов, так что чужих данных
// это не портит, а лишней аллокации на горячем пути нет.
func shiftCuts(cuts []core.CutPoint, by int) {
	for i := range cuts {
		cuts[i].Offset -= by
	}
}

// cutOffsetOf возвращает смещение точки разреза заданного вида, если она есть.
func cutOffsetOf(cuts []core.CutPoint, kind core.CutKind) (int, bool) {
	for _, c := range cuts {
		if c.Kind == kind {
			return c.Offset, true
		}
	}
	return 0, false
}

// segmentAt находит индекс сегмента, в котором лежит абсолютное смещение off, и
// смещение начала этого сегмента в склейке. Если off за пределами — последний
// сегмент (защитная сетка; при корректных данных не достигается).
func segmentAt(segLens []int, off int) (idx, segOff int) {
	acc := 0
	for i, n := range segLens {
		if off < acc+n {
			return i, acc
		}
		acc += n
	}
	last := len(segLens) - 1
	if last < 0 {
		return 0, 0
	}
	return last, acc - segLens[last]
}
