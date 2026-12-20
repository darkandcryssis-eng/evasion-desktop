package intercept

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/executor"
	"github.com/fitting-1c/evasion/internal/flow"
	"github.com/fitting-1c/evasion/internal/packet"
	"github.com/fitting-1c/evasion/internal/proxy"
)

// HelloParser извлекает из распознанного ClientHello то, что нужно для выбора и
// применения стратегии: имя сервера и структурные точки разреза.
//
// Инъектируется, чтобы ядро цикла не зависело от tlsparse и проверялось без
// него (тот же приём разделения, что в flow и packetexec). Настоящий адаптер —
// TLSHelloParser. ok == false означает, что разобрать не удалось: соединение
// пропускается без изменений.
type HelloParser func(hello []byte) (sni string, cuts []core.CutPoint, ok bool)

// Options задаёт зависимости контура.
type Options struct {
	IncludePacketMetadata bool
	// ShortHelloFallback режет внутри имени ClientHello, слишком короткий для
	// tcp_overlap. Только для фиксированных стратегий: в песочнице подмена
	// приписала бы успех кандидату, который не исполнялся.
	ShortHelloFallback bool
	// Source, Sink — захват пакетов.
	Source capture.PacketSource
	Sink   capture.PacketSink
	// DesyncSink optionally selects a separate sender for modified ClientHello.
	// Returning nil preserves Sink; ordinary traffic always uses Sink.
	DesyncSink func(sni string) capture.PacketSink
	// Flows — таблица потоков с настроенным детектором ClientHello.
	Flows *flow.Table
	// Provider — выбор стратегии по метаданным соединения.
	Provider proxy.StrategyProvider
	// Exec — пакетный исполнитель (packetexec.New()).
	Exec executor.Executor
	// Parse — разбор ClientHello (SNI, точки разреза).
	Parse HelloParser
	// Logger — журнал; nil допустим (пишет в никуда).
	Logger *slog.Logger
	// Now — источник времени для таблицы потоков; nil означает time.Now.
	Now func() time.Time
	// OnClientHello — необязательный наблюдатель: вызывается с именем сервера
	// (SNI) на каждом распознанном исходящем TCP ClientHello, до выбора и
	// применения стратегии. Нужен трекеру QUIC-only (3.3): по нему видно, что
	// приложение откатилось на TCP после блокировки QUIC. nil допустим и ничего
	// не меняет. Вешается только на продуктовый путь: трафик песочницы
	// синтетический и к признаку QUIC-only отношения не имеет.
	OnClientHello func(sni string)
	// OnClientHelloAddr — необязательный наблюдатель (SNI + адрес назначения)
	// на каждом распознанном исходящем TCP ClientHello. Используется для
	// пополнения таблицы соответствия домен→IP прозрачного TCP-редиректа.
	OnClientHelloAddr func(sni string, remote netip.AddrPort)
	// OnHelloDecision reports the terminal strategy result for a parsed ClientHello.
	OnHelloDecision func(pkt capture.Packet, sni string, strategy core.StrategyID, outcome string)
	// OnPassive — необязательный приёмник пассивных наблюдений срыва (5.10):
	// вызывается при повторной отправке ClientHello на уже решённом потоке.
	// Повтор означает, что первая попытка осталась без ответа, — бесплатный
	// признак, что стратегия на этой цели загибается, без единой пробы. nil
	// допустим. Вешается только на продуктовый путь: повтор на синтетическом
	// трафике песочницы к живому сигналу отношения не имеет (её исход и так
	// меряется пробой).
	OnPassive func(PassiveEvent)
	// OnStall — необязательный приёмник зависаний после рукопожатия: имя
	// сервера и применялся ли к соединению приём. Вызывается и для
	// соединений вне радиуса, которые движок не трогал.
	OnStall func(sni string, desynced bool)
	// IgnoreFailure — необязательный фильтр: соединения с этого локального
	// порта открыла сама программа (проверка адресов), их срыв не должен
	// сдвигать ротацию стратегий живого трафика.
	IgnoreFailure func(localPort uint16) bool
	// OnHang — необязательный сторож зависания: вызывается один раз, если
	// обработка одного пакета длится дольше HangAfter. Перехваченные пакеты в
	// это время стоят в очереди драйвера, поэтому вызывающий обязан снять
	// перехват (закрыть дескриптор), а не ждать.
	OnHang func(stuck time.Duration)
	// HangAfter — порог сторожа; ноль — DefaultHangAfter.
	HangAfter time.Duration
	// Observer — расширенный наблюдатель жизненного цикла соединения.
	// Получает коррелированные события каждого соединения:
	// увиденный ClientHello, применённая/непримененная стратегия, пассивный
	// retransmit. Используется для записи в events.jsonl и для rtctrack.
	// nil допустим; старые хуки OnClientHello/OnPassive продолжают работать
	// независимо.
	Observer Observer
	// Blocklist — набор SNI, с которыми движок НЕ пытается десинкаться
	// (пропускает сырьём). Нужен для «быстрого фидбека»: если конкретный
	// RTC-сервер TSPU всегда роняет, попытки десинка туда — потеря времени.
	// Сырой пропуск → DPI увидит SNI → RST → Discord моментально следующий
	// сервер (вместо TCP RTO backoff'а). Blocklist обновляется автопилотом
	// на основе статистики rtctrack. nil допустим — тогда ничего не
	// блокируется.
	Blocklist Blocklist
}

// Blocklist — набор SNI, которые движок не должен пытаться десинкать.
// Контракт: Contains должна быть ОЧЕНЬ быстрой (hot path), без аллокаций.
// Типичная реализация — чтение атомарного указателя на map[string]struct{}.
type Blocklist interface {
	// Contains сообщает, в блок-листе ли SNI.
	Contains(sni string) bool
}

// Observer — расширенный приёмник событий жизненного цикла соединения.
//
// Все методы вызываются синхронно из горутины движка и НЕ ДОЛЖНЫ блокироваться.
// Типичная реализация — тонкая обёртка над events.Writer с асинхронным
// приёмом; тяжёлая работа (сетевой I/O, диск) не допускается.
//
// FlowID — непрозрачный коррелирующий идентификатор одного TCP-соединения в
// пределах запуска движка; одни и те же FlowID = одно соединение. Генерируется
// движком хешированием flow.Key, вызывающему разбирать его не нужно.
type Observer interface {
	// OnClientHelloSeen — распознан ClientHello. assembled = true, если имя
	// собрано из нескольких сегментов (многосегментный путь).
	OnClientHelloSeen(flowID uint64, sni string, assembled bool)
	// OnStrategyApplied — стратегия применена, пакеты отправлены.
	OnStrategyApplied(flowID uint64, sni string, strategyID core.StrategyID)
	// OnStrategyFailed — стратегия не применена (не исполнима, вне радиуса,
	// отказ сборки). reason — короткая строка-причина.
	OnStrategyFailed(flowID uint64, sni string, strategyID core.StrategyID, reason string)
	// OnPassiveRetransmit — повтор ClientHello, пассивный признак срыва.
	OnPassiveRetransmit(flowID uint64, sni string, target string, strategyID core.StrategyID)
}

// PassiveEvent — пассивное наблюдение срыва соединения (5.10).
//
// Атрибутируется стратегии, выбранной для этого имени текущим снимком, — тем же
// выбором, что у настоящего соединения. Вес такого наблюдения ниже активного
// (0.3, store.SourcePassive): условия не контролируются, и ретрансмиссия бывает
// от обычной потери пакета, поэтому вывод делается по накоплению.
type PassiveEvent struct {
	// SNI — имя сервера из повторного ClientHello.
	SNI string
	// StrategyID — стратегия, выбранная для этого имени сейчас.
	StrategyID core.StrategyID
	// Target — цель радиуса, которой принадлежит имя.
	Target string
}

// Engine — контур перехвата.
type Engine struct {
	includePacketMetadata bool
	src                   capture.PacketSource
	sink                  capture.PacketSink
	desyncSink            func(string) capture.PacketSink
	flows                 *flow.Table
	prov                  proxy.StrategyProvider
	exec                  executor.Executor
	parse                 HelloParser
	shortHelloFallback    bool
	log                   *slog.Logger
	now                   func() time.Time
	onCH                  func(sni string)
	onCHAddr              func(sni string, remote netip.AddrPort)
	onHelloDecision       func(capture.Packet, string, core.StrategyID, string)
	onPsv                 func(PassiveEvent)
	onStall               func(sni string, desynced bool)
	ignoreFailure         func(localPort uint16) bool
	onHang                func(stuck time.Duration)
	hangAfter             time.Duration
	plainFlows            map[desyncKey]string
	obs                   Observer
	block                 Blocklist
	failureMu             sync.Mutex
	recentDesync          map[desyncKey]desyncRecord
	probeMu               sync.Mutex
	probeApplications     map[desyncKey]*core.StrategyID
	lastDesyncPrune       time.Time
	passiveLogMu          sync.Mutex
	lastPassiveLogs       map[string]time.Time

	// Счётчики разбора ClientHello (принадлежат горутине Run, без синхронизации).
	// Нужны наблюдаемости: отличить «десинк применён, но не помог» от «десинк
	// не применялся, потому что ClientHello не собрался».
	//
	//   - helloComplete — имя видно в первом сегменте, десинк применён сразу;
	//   - helloAssembled — имя нашлось во втором-третьем сегменте после сборки,
	//     десинк применён к тому сегменту;
	//   - helloMultiseg — собрать ClientHello не удалось (имя не показалось в
	//     пределах склейки или склейку оборвал разрыв нумерации), десинк мимо.
	helloComplete  int
	helloAssembled int
	helloMultiseg  int
	// multisegReason — разбивка пропусков многосегментной сборки по причине
	// (индекс — значение flow.GiveUpReason). Нужна, чтобы отличить разрыв
	// нумерации вперёд от исчерпания лимита или холостых повторов и чинить
	// прицельно. Размер с запасом; индекс проверяется перед записью.
	multisegReason [8]int
	// retransmits — повторы ClientHello (пассивный признак срыва, 5.10). В
	// сводке, чтобы срыв был виден человеку, а не только копился в оценках.
	retransmits int
	// stalls — зависания после рукопожатия: сегмент с данными переслан
	// несколько раз без ответа.
	stalls        int
	lastHelloLog  time.Time
	lastFlowSweep time.Time

	// transparent — прозрачный режим killswitch. Атомарный, потому что
	// поднимается сторожем из другой горутины, а читается в цикле на каждый
	// пакет.
	transparent atomic.Bool
	// busySince — монотонное время начала обработки текущего пакета, ноль —
	// цикл простаивает. Читает сторож из своей горутины.
	busySince atomic.Int64
	async     *asyncRun
	mss       *MSSTable
}

type FailureReporter interface {
	ReportFailure(sni string, failed core.StrategyID)
}

type desyncKey struct {
	remote    netip.AddrPort
	localPort uint16
}

type desyncRecord struct {
	selectedID core.StrategyID
	sni        string
	strategyID core.StrategyID
	at         time.Time
}

const (
	recentDesyncWindow = 5 * time.Second
	passiveLogInterval = 5 * time.Second
	// stallDesyncWindow — сколько запись о применённом приёме ждёт признака
	// зависания после рукопожатия; совпадает с окном слежения в таблице потоков.
	stallDesyncWindow    = 60 * time.Second
	recentDesyncCapacity = 4096
	passiveLogCapacity   = 4096
	maxAsyncWorkers      = 256
)

type receiveEvent struct {
	pkt capture.Packet
	err error
}

type asyncCompletion struct {
	flowID uint64
	finish func()
}

type pendingFlow struct {
	queue []capture.Packet
}

type asyncRun struct {
	ctx         context.Context
	cancel      context.CancelFunc
	completions chan asyncCompletion
	mu          sync.Mutex
	active      map[uint64]*pendingFlow
	workerCount int
	workers     sync.WaitGroup
}

func (r *asyncRun) start(flowID uint64, work func(context.Context) func()) bool {
	if r == nil || r.workerCount >= maxAsyncWorkers {
		return false
	}
	r.mu.Lock()
	if r.active[flowID] != nil {
		r.mu.Unlock()
		return false
	}
	r.active[flowID] = &pendingFlow{}
	r.mu.Unlock()
	r.workerCount++
	r.workers.Add(1)
	go func() {
		defer r.workers.Done()
		r.completions <- asyncCompletion{flowID: flowID, finish: work(r.ctx)}
	}()
	return true
}

// New создаёт контур, проверив обязательные зависимости.
func New(opts Options) (*Engine, error) {
	switch {
	case opts.Source == nil:
		return nil, errors.New("intercept: не задан источник пакетов")
	case opts.Sink == nil:
		return nil, errors.New("intercept: не задан приёмник пакетов")
	case opts.Flows == nil:
		return nil, errors.New("intercept: не задана таблица потоков")
	case opts.Provider == nil:
		return nil, errors.New("intercept: не задан провайдер стратегий")
	case opts.Exec == nil:
		return nil, errors.New("intercept: не задан исполнитель")
	case opts.Parse == nil:
		return nil, errors.New("intercept: не задан разбор ClientHello")
	}
	e := &Engine{
		src:                   opts.Source,
		sink:                  opts.Sink,
		desyncSink:            opts.DesyncSink,
		flows:                 opts.Flows,
		prov:                  opts.Provider,
		exec:                  opts.Exec,
		parse:                 opts.Parse,
		shortHelloFallback:    opts.ShortHelloFallback,
		includePacketMetadata: opts.IncludePacketMetadata,
		log:                   opts.Logger,
		now:                   opts.Now,
		onCH:                  opts.OnClientHello,
		onCHAddr:              opts.OnClientHelloAddr,
		onHelloDecision:       opts.OnHelloDecision,
		onPsv:                 opts.OnPassive,
		onStall:               opts.OnStall,
		ignoreFailure:         opts.IgnoreFailure,
		onHang:                opts.OnHang,
		hangAfter:             opts.HangAfter,
		obs:                   opts.Observer,
		block:                 opts.Blocklist,
	}
	if e.log == nil {
		e.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if e.now == nil {
		e.now = time.Now
	}
	e.mss = NewMSSTable(e.now)
	return e, nil
}

// SetTransparent переводит контур в прозрачный режим или обратно. Вызывается
// killswitch-сторожем.
func (e *Engine) SetTransparent(on bool) { e.transparent.Store(on) }

// Transparent сообщает, в прозрачном ли режиме контур.
func (e *Engine) Transparent() bool { return e.transparent.Load() }

// Run ведёт цикл перехвата до ошибки источника или отмены контекста.
//
// Приёмная горутина копирует буфер источника; таблица потоков и callbacks
// остаются во владении этой горутины. Задержанные планы завершаются через
// очередь результатов, сохраняя FIFO-порядок пакетов одного потока.
func (e *Engine) Run(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	state := &asyncRun{
		ctx:         runCtx,
		cancel:      cancel,
		completions: make(chan asyncCompletion, maxAsyncWorkers),
		active:      make(map[uint64]*pendingFlow),
	}
	e.async = state
	defer func() {
		cancel()
		e.async = nil
	}()

	if e.onHang != nil {
		go e.watchHang(runCtx)
	}

	received := make(chan receiveEvent, 1)
	readerDone := make(chan struct{})
	stopReader := make(chan struct{})
	defer close(stopReader)
	go func() {
		defer close(readerDone)
		defer close(received)
		for {
			pkt, err := e.src.Recv()
			if err == nil {
				pkt = clonePacket(pkt)
			}
			select {
			case received <- receiveEvent{pkt: pkt, err: err}:
			case <-stopReader:
				return
			}
			if err != nil {
				return
			}
		}
	}()

	sourceDone := false
	for {
		if sourceDone && state.workerCount == 0 {
			state.workers.Wait()
			<-readerDone
			return nil
		}
		select {
		case <-ctx.Done():
			e.stopAsyncRun(state, received, readerDone, true)
			return ctx.Err()
		case event, ok := <-received:
			if !ok {
				received = nil
				sourceDone = true
				continue
			}
			if event.err != nil {
				received = nil
				if errors.Is(event.err, io.EOF) {
					sourceDone = true
					continue
				}
				if ctx.Err() != nil {
					e.stopAsyncRun(state, received, readerDone, true)
					return ctx.Err()
				}
				err := fmt.Errorf("intercept: приём пакета: %w", event.err)
				e.stopAsyncRun(state, received, readerDone, true)
				return err
			}
			if ctx.Err() != nil {
				e.forwardOrQueue(state, event.pkt)
				e.stopAsyncRun(state, received, readerDone, true)
				return ctx.Err()
			}
			if state.queuePending(event.pkt) {
				continue
			}
			e.handleWatched(runCtx, event.pkt)
		case result := <-state.completions:
			state.workerCount--
			result.finish()
			e.drainPending(state, result.flowID)
		}
	}
}

// DefaultHangAfter — сколько может длиться обработка одного пакета, прежде чем
// сторож сочтёт цикл зависшим. Штатно это микросекунды; очередь драйвера
// держит пакет около двух секунд, дольше ждать нечего.
const DefaultHangAfter = 5 * time.Second

var hangClockStart = time.Now()

func hangClock() int64 { return int64(time.Since(hangClockStart)) + 1 }

func (e *Engine) handleWatched(ctx context.Context, pkt capture.Packet) {
	e.busySince.Store(hangClock())
	e.handle(ctx, pkt)
	e.busySince.Store(0)
}

// watchHang следит, что цикл не застрял на одном пакете. Часы свои, не e.now:
// сторож меряет настоящее время, а не подменённое в тестах.
func (e *Engine) watchHang(ctx context.Context) {
	limit := e.hangAfter
	if limit <= 0 {
		limit = DefaultHangAfter
	}
	t := time.NewTicker(limit / 5)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			since := e.busySince.Load()
			if since == 0 {
				continue
			}
			if stuck := time.Duration(hangClock() - since); stuck >= limit {
				e.onHang(stuck)
				return
			}
		}
	}
}

func (e *Engine) drainPending(state *asyncRun, flowID uint64) {
	state.mu.Lock()
	pending := state.active[flowID]
	if pending == nil {
		state.mu.Unlock()
		return
	}
	delete(state.active, flowID)
	state.mu.Unlock()
	for i, pkt := range pending.queue {
		state.mu.Lock()
		if next := state.active[flowID]; next != nil {
			next.queue = append(next.queue, pending.queue[i:]...)
			state.mu.Unlock()
			return
		}
		state.mu.Unlock()
		e.handleWatched(state.ctx, pkt)
	}
}

func (e *Engine) stopAsyncRun(state *asyncRun, received <-chan receiveEvent, readerDone <-chan struct{}, stopSource bool) {
	state.cancel()
	waitReader := false
	if stopSource {
		if source, ok := e.src.(interface{ ShutdownReceive() error }); ok {
			waitReader = source.ShutdownReceive() == nil
		}
	}

	for state.workerCount > 0 {
		select {
		case result := <-state.completions:
			state.workerCount--
			result.finish()
			e.forwardPending(state, result.flowID)
		case event, ok := <-received:
			if !ok {
				received = nil
				continue
			}
			if event.err == nil {
				e.forwardOrQueue(state, event.pkt)
			}
		case <-readerDone:
			readerDone = nil
		}
	}
	state.workers.Wait()

	if waitReader && readerDone != nil {
		for readerDone != nil {
			select {
			case event, ok := <-received:
				if !ok {
					received = nil
					continue
				}
				if event.err == nil {
					e.forwardOrQueue(state, event.pkt)
				}
			case <-readerDone:
				readerDone = nil
			}
		}
	}
	e.forwardAllPending(state)
	for received != nil {
		select {
		case event, ok := <-received:
			if !ok {
				received = nil
				continue
			}
			if event.err == nil {
				e.forwardOrQueue(state, event.pkt)
			}
		default:
			received = nil
		}
	}
	e.forwardAllPending(state)
}

func (e *Engine) forwardAllPending(state *asyncRun) {
	state.mu.Lock()
	flowIDs := make([]uint64, 0, len(state.active))
	for flowID := range state.active {
		flowIDs = append(flowIDs, flowID)
	}
	state.mu.Unlock()
	for _, flowID := range flowIDs {
		e.forwardPending(state, flowID)
	}
}

func (e *Engine) forwardOrQueue(state *asyncRun, pkt capture.Packet) {
	if !state.queuePending(pkt) {
		e.forward(pkt)
	}
}

func (r *asyncRun) queuePending(pkt capture.Packet) bool {
	if r.workerCount == 0 {
		return false
	}
	flowID, ok := packetFlowID(pkt)
	if !ok {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if pending := r.active[flowID]; pending != nil {
		// The reader already transferred ownership of a copy.
		pending.queue = append(pending.queue, pkt)
		return true
	}
	return false
}

func (e *Engine) forwardPending(state *asyncRun, flowID uint64) {
	state.mu.Lock()
	pending := state.active[flowID]
	if pending == nil {
		state.mu.Unlock()
		return
	}
	delete(state.active, flowID)
	state.mu.Unlock()
	for _, pkt := range pending.queue {
		e.forward(pkt)
	}
}

func clonePacket(pkt capture.Packet) capture.Packet {
	pkt.Data = append([]byte(nil), pkt.Data...)
	return pkt
}

func packetFlowID(pkt capture.Packet) (uint64, bool) {
	d, err := packet.Dissect(pkt.Data)
	if err != nil || d.Protocol != packet.ProtoTCP {
		return 0, false
	}
	key, ok := keyOf(d, pkt.Data)
	if !ok {
		return 0, false
	}
	return hashFlowKey(key), true
}

// handle обрабатывает один пакет.
func (e *Engine) handle(ctx context.Context, pkt capture.Packet) {
	// Killswitch: прозрачный режим не трогает ничего.
	if e.transparent.Load() {
		e.forward(pkt)
		return
	}

	d, err := packet.Dissect(pkt.Data)
	if err != nil {
		// Неразобранный пакет пропускаем: решать по нему нечего, а ронять
		// чужой трафик из-за своей неспособности разобрать нельзя.
		e.forward(pkt)
		return
	}

	// Интересны только исходящие TCP с полезной нагрузкой. Всё прочее — мимо
	// (4.2 правило 3): входящие, не-TCP, пустые сегменты рукопожатия.
	if pkt.Dir != core.DirectionOutbound || d.Protocol != packet.ProtoTCP {
		e.forward(pkt)
		return
	}
	payload, _ := d.Payload(pkt.Data)

	th, hasTCP := d.TCP(pkt.Data)
	if !hasTCP {
		e.forward(pkt)
		return
	}
	key, ok := keyOf(d, pkt.Data)
	if !ok {
		e.forward(pkt)
		return
	}

	now := e.now()
	// Keep maintenance on the owning goroutine; a full table bypasses desync.
	if e.lastFlowSweep.IsZero() || now.Sub(e.lastFlowSweep) >= time.Second {
		e.flows.Sweep(now)
		e.lastFlowSweep = now
	}
	flags := th.Flags()
	if flags&packet.FlagSYN != 0 && flags&packet.FlagACK == 0 {
		// A reused TCP tuple belongs to a new connection.
		e.flows.Forget(key)
		if mss, err := th.MSS(); err == nil && mss > 0 {
			if dk, ok := desyncKeyForPacket(pkt); ok {
				e.mss.ObserveOutboundSYN(dk.remote, dk.localPort, mss)
			}
		}
		// Strip TCP Fast Open (RFC 7413, kind 34) on plain SYN packets:
		// many RF ISP middleboxes silently blackhole TFO SYNs for 2–3s.
		if len(payload) == 0 && th.StripOption(packet.TCPOptFastOpen) {
			d.RecomputeChecksums(pkt.Data)
		}
	}
	if flags&(packet.FlagFIN|packet.FlagRST) != 0 {
		defer e.flows.Forget(key)
		if len(payload) == 0 || flags&packet.FlagRST != 0 {
			e.forward(pkt)
			return
		}
	}
	act := e.flows.Outbound(key, th.Seq(), payload, now)

	switch {
	case act.Buffering:
		// Сегмент удержан под сборку многосегментного ClientHello: в сеть он
		// пока не идёт, байты уже в таблице. Ничего не шлём и ничего не считаем —
		// решение будет на более позднем сегменте.
		return

	case act.Disposition == flow.Apply:
		flowID := hashFlowKey(key)
		// Пакет исходящий (проверено выше), поэтому исходный порт TCP — это
		// локальный порт соединения. Он нужен провайдеру песочницы, который
		// выбирает стратегию по порту, а не по SNI (5.2).
		if len(act.SegLens) >= 2 {
			// Имя нашлось не в первом сегменте: ClientHello собран из нескольких.
			e.helloAssembled++
			e.applyAssembled(ctx, pkt, act, th.SrcPort(), flowID)
		} else {
			e.helloComplete++
			e.applySingle(ctx, pkt, act.Hello, act.BaseSeq, th.SrcPort(), flowID)
		}

	case act.Incomplete:
		// Многосегментный ClientHello собрать не удалось — десинк мимо.
		// Удержанные до этого сегменты ещё не отправлены: досылаем их сырьём по
		// исходным границам, затем пропускаем текущий пакет.
		e.helloMultiseg++
		if int(act.Reason) < len(e.multisegReason) {
			e.multisegReason[act.Reason]++
		}
		e.emitHeldRange(ctx, pkt, act.Hello, act.BaseSeq, act.SegLens, 0, len(act.SegLens))
		e.forward(pkt)

	case act.Retransmit:
		flowID := hashFlowKey(key)
		// Повтор ClientHello — первая попытка осталась без ответа (5.10).
		// Это пассивный признак срыва: кормим наблюдателя, но стратегию
		// ПЕРЕприменять НЕ пытаемся — просто пропускаем сырьём.
		//
		// Прежний «второй шанс» (applySingle заново) создавал шторм
		// ретрансмитов на многосегментных ClientHello: ~1:1 с собранными
		// (повторов=60 на 61 многосегментных в живом прогоне). При одном и
		// том же приёме втором пропуск не меняет результата — DPI отвечает
		// одинаково. Хуже: двойной десинк создаёт seq-конфликты на уже
		// частично отправленном потоке, и клиентская TCP ждёт TCP RTO
		// (~15-30 с × экспоненциальный backoff), прежде чем сдаться и
		// перейти на следующий RTC-сервер Discord. Это и есть пресловутый
		// затуп AUTHENTICATING на 1-2 минуты.
		//
		// Пропуск сырьём делает отказ быстрее: DPI увидит SNI открытым
		// текстом, RST'нёт поток, Discord моментально переходит к
		// следующему серверу. Один сервер = одна проба; живой — живой,
		// мёртвый — быстро отбрасывается. Пассивный сигнал всё равно
		// записывается в оценку стратегии — только через OnPassive, без
		// повторной отправки пакетов.
		e.retransmits++
		e.observePassive(act.Hello, flowID, pkt)
		e.forward(pkt)

	case act.Stalled:
		// Рукопожатие прошло, но данные клиента остаются без ответа: приём
		// пропустил ClientHello и оставил DPI в состоянии, в котором тот душит
		// соединение дальше. Для ротации это такой же срыв, как повтор
		// ClientHello; сам пакет проходит без изменений.
		e.stalls++
		e.observeStall(pkt)
		e.forward(pkt)

	default:
		// Pass: не-TLS, уже settled или прозрачный режим таблицы (переполнение).
		e.forward(pkt)
	}

	e.maybeLogHello()
}

// helloLogEvery — не чаще этого срока печатается сводка по ClientHello.
const helloLogEvery = 30 * time.Second

// maybeLogHello печатает сводку разбора ClientHello: сколько десинкнуто по
// первому сегменту (имя видно сразу), сколько собрано из нескольких сегментов
// (имя во втором-третьем) и сколько пропущено (собрать не удалось). Нужна, чтобы
// отличить «приём не сработал» от «приём к цели не применялся». Первый вызов
// печатает сразу, дальше — не чаще helloLogEvery.
func (e *Engine) maybeLogHello() {
	if e.helloComplete == 0 && e.helloAssembled == 0 && e.helloMultiseg == 0 && e.retransmits == 0 && e.stalls == 0 {
		return
	}
	now := e.now()
	if !e.lastHelloLog.IsZero() && now.Sub(e.lastHelloLog) < helloLogEvery {
		return
	}
	e.lastHelloLog = now
	args := []any{
		"целых_десинк_применим", e.helloComplete,
		"многосегментных_собрано", e.helloAssembled,
		"многосегментных_пропущено", e.helloMultiseg,
		"повторов_clienthello", e.retransmits,
		"зависаний_после_рукопожатия", e.stalls,
	}
	// Разбивку причин печатаем, только когда есть что пропускать: иначе строка
	// пуста и лишь зашумляет журнал.
	if e.helloMultiseg > 0 {
		args = append(args, "пропущено_причины", e.multisegReasonSummary())
	}
	e.log.Info("перехват: разбор ClientHello", args...)
}

// multisegReasonSummary собирает человекочитаемую разбивку пропусков по
// причинам, напр. "разрыв_seq:2 не_tls:1". Порядок — по значению причины,
// нулевые опускаются. Пусто означает «пропусков не было».
func (e *Engine) multisegReasonSummary() string {
	var parts []string
	for r, n := range e.multisegReason {
		if n == 0 {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s:%d", flow.GiveUpReason(r).String(), n))
	}
	return strings.Join(parts, " ")
}

// observePassive связывает повтор ClientHello с последней применённой
// стратегией потока и сообщает о возможном срыве. Разбор нагрузки здесь не
// горячий путь — повтор ClientHello редок.
func (e *Engine) observePassive(hello []byte, flowID uint64, pkt capture.Packet) {
	reporter, reportsFailures := e.prov.(FailureReporter)
	if e.onPsv == nil && e.obs == nil && !reportsFailures {
		return
	}
	sni, _, ok := e.parse(hello)
	if !ok {
		return
	}
	record, hasApplied := e.takeRecentDesyncForPacket(pkt)
	if key, ok := desyncKeyForPacket(pkt); ok && e.ignored(key) {
		return
	}
	if reportsFailures && hasApplied && record.strategyID != "" {
		reporter.ReportFailure(sni, record.selectedID)
	}
	sel := e.prov.Select(proxy.ConnMeta{SNI: sni, IsClientHello: true})
	if hasApplied && record.strategyID != "" {
		sel.ID = record.strategyID
	}
	strategyID := sel.ID
	if hasApplied {
		strategyID = record.strategyID
	}
	e.logPassiveRetransmit(sni, strategyID)
	if e.onPsv == nil && e.obs == nil {
		return
	}
	if sel.Strategy == nil || sel.Target == "" {
		return
	}
	if e.onPsv != nil {
		e.onPsv(PassiveEvent{SNI: sni, StrategyID: sel.ID, Target: sel.Target})
	}
	if e.obs != nil {
		e.obs.OnPassiveRetransmit(flowID, sni, sel.Target, sel.ID)
	}
}

func (e *Engine) logPassiveRetransmit(sni string, strategyID core.StrategyID) {
	if e.log == nil {
		return
	}
	now := e.now()
	e.passiveLogMu.Lock()
	if e.lastPassiveLogs == nil {
		e.lastPassiveLogs = make(map[string]time.Time)
	}
	if last, ok := e.lastPassiveLogs[sni]; ok && now.Sub(last) < passiveLogInterval {
		e.passiveLogMu.Unlock()
		return
	}
	if len(e.lastPassiveLogs) >= passiveLogCapacity {
		oldestSNI := ""
		var oldest time.Time
		for name, loggedAt := range e.lastPassiveLogs {
			if oldestSNI == "" || loggedAt.Before(oldest) {
				oldestSNI, oldest = name, loggedAt
			}
		}
		delete(e.lastPassiveLogs, oldestSNI)
	}
	e.lastPassiveLogs[sni] = now
	e.passiveLogMu.Unlock()
	e.log.Info("повтор ClientHello", "sni", sni, "strategy", strategyID)
}

// forward пропускает пакет без изменений (повторная инъекция).
func (e *Engine) forward(pkt capture.Packet) {
	if err := e.sink.Send(pkt); err != nil {
		e.log.Warn("не удалось пропустить пакет", "err", err)
	}
}

// hashFlowKey сворачивает flow.Key в 64-битный идентификатор для корреляции
// событий одного соединения в events.jsonl.
//
// Это НЕ криптографический хеш — только короткая метка. Коллизии возможны,
// но на масштабах сессии (единицы тысяч потоков) FNV-64 даёт достаточную
// уникальность для чтения глазами и для группировки `jq -s 'group_by(.flow)'`.
func hashFlowKey(k flow.Key) uint64 {
	var buf [36]byte
	copy(buf[0:16], k.A.IP[:])
	buf[16] = byte(k.A.Port >> 8)
	buf[17] = byte(k.A.Port)
	copy(buf[18:34], k.B.IP[:])
	buf[34] = byte(k.B.Port >> 8)
	buf[35] = byte(k.B.Port)

	// FNV-1a 64-bit — одна строка, без зависимостей.
	const (
		offset64 uint64 = 14695981039346656037
		prime64  uint64 = 1099511628211
	)
	h := offset64
	for _, b := range buf {
		h ^= uint64(b)
		h *= prime64
	}
	return h
}

// keyOf строит ключ потока из адресов и портов разобранного пакета.
func keyOf(d packet.Dissection, buf []byte) (flow.Key, bool) {
	th, ok := d.TCP(buf)
	if !ok {
		return flow.Key{}, false
	}
	var src, dst net.IP
	switch d.Version {
	case packet.Version4:
		h, ok := d.IPv4(buf)
		if !ok {
			return flow.Key{}, false
		}
		src, dst = net.IP(h.Src()), net.IP(h.Dst())
	case packet.Version6:
		h, ok := d.IPv6(buf)
		if !ok {
			return flow.Key{}, false
		}
		src, dst = net.IP(h.Src()), net.IP(h.Dst())
	default:
		return flow.Key{}, false
	}
	return flow.NewKey(src, th.SrcPort(), dst, th.DstPort()), true
}

func (e *Engine) packetConnMeta(pkt capture.Packet, sni string, localPort uint16, length int) proxy.ConnMeta {
	meta := proxy.ConnMeta{SNI: sni, IsClientHello: true, LocalPort: localPort}
	if !e.includePacketMetadata {
		return meta
	}
	meta.PayloadLength = length
	d, err := packet.Dissect(pkt.Data)
	if err != nil {
		return meta
	}
	if h, ok := d.TCP(pkt.Data); ok {
		meta.Port = h.DstPort()
	}
	var dst []byte
	if h, ok := d.IPv4(pkt.Data); ok {
		dst = h.Dst()
	} else if h, ok := d.IPv6(pkt.Data); ok {
		dst = h.Dst()
	}
	if ip, ok := netip.AddrFromSlice(dst); ok {
		meta.Host = ip.Unmap().String()
	}
	return meta
}
