package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/discordvoice"
	"github.com/fitting-1c/evasion/internal/packet"
	"github.com/fitting-1c/evasion/internal/windivert"
)

// После ответа на IP discovery клиент ведёт по тому же потоку звук. Провайдер
// может пропустить открытие потока и задушить сам звук, поэтому способ
// открытия оценивается не по ответу на запрос, а по потоку: если клиент шлёт
// звук, а от сервера ничего не приходит, способ не подошёл — берётся следующий,
// и клиент переподключается, чтобы открыть поток заново.
const (
	voiceFlowAliveIn = 3                // столько пакетов сервера — звук идёт
	voiceFlowJudge   = 12 * time.Second // срок, за который они должны прийти
	voiceFlowMinOut  = 20               // и не меньше стольких пакетов клиента за это время
	voiceFlowIdle    = 45 * time.Second // поток без пакетов клиента снимается с наблюдения
	voiceFlowReport  = 10 * time.Second
	voiceFlowMax     = 4
)

type voiceFlowVerdict uint8

const (
	voiceFlowUndecided voiceFlowVerdict = iota
	voiceFlowAlive
	voiceFlowDead
)

// voiceFlowState — счёт пакетов одного потока. Принадлежит циклу потока.
type voiceFlowState struct {
	out, in  int
	since    time.Time // начало текущего отсчёта
	sinceOut int       // пакетов клиента с начала отсчёта
	sinceIn  int
	verdict  voiceFlowVerdict
}

func newVoiceFlowState(now time.Time) *voiceFlowState { return &voiceFlowState{since: now} }

// packet учитывает пакет и возвращает новый вердикт, если он только что
// вынесен, иначе voiceFlowUndecided.
func (s *voiceFlowState) packet(inbound bool, now time.Time) voiceFlowVerdict {
	if inbound {
		s.in++
		s.sinceIn++
	} else {
		s.out++
		s.sinceOut++
	}
	switch {
	case s.sinceIn >= voiceFlowAliveIn:
		// Звук идёт: отсчёт начинается заново, чтобы заметить и поздний обрыв.
		s.since, s.sinceOut, s.sinceIn = now, 0, 0
		if s.verdict != voiceFlowAlive {
			s.verdict = voiceFlowAlive
			return voiceFlowAlive
		}
	case now.Sub(s.since) >= voiceFlowJudge && s.sinceOut >= voiceFlowMinOut:
		s.since, s.sinceOut, s.sinceIn = now, 0, 0
		if s.verdict != voiceFlowDead {
			s.verdict = voiceFlowDead
			return voiceFlowDead
		}
	case now.Sub(s.since) >= voiceFlowJudge:
		// Клиент сам почти не шлёт: судить не по чему.
		s.since, s.sinceOut, s.sinceIn = now, 0, 0
	}
	return voiceFlowUndecided
}

type voiceFlows struct {
	ctx    context.Context
	logger *slog.Logger
	open   func(filter string) (quicCapture, error)

	probes *voiceProbes
	local  *voiceLocal

	mu      sync.Mutex
	active  map[netip.AddrPort]func()
	probing bool
	probed  time.Time
}

func newVoiceFlows(ctx context.Context, logger *slog.Logger) *voiceFlows {
	return &voiceFlows{ctx: ctx, logger: logger, probes: newVoiceProbes(), active: make(map[netip.AddrPort]func()),
		open: func(filter string) (quicCapture, error) { return windivert.Open(filter) }}
}

// voiceReplySource возвращает адрес сервера, приславшего ответ IP discovery.
func voiceReplySource(pkt capture.Packet) (server netip.AddrPort, clientPort uint16, ok bool) {
	d, err := packet.Dissect(pkt.Data)
	if err != nil || d.Protocol != packet.ProtoUDP {
		return netip.AddrPort{}, 0, false
	}
	u, ok := d.UDP(pkt.Data)
	addr := packetSrcIP(pkt.Data, d)
	payload, hasPayload := d.Payload(pkt.Data)
	if !ok || !addr.Is4() || !hasPayload || !discordvoice.IsIPDiscovery(payload) {
		return netip.AddrPort{}, 0, false
	}
	return netip.AddrPortFrom(addr, u.SrcPort()), u.DstPort(), true
}

// Watch берёт под наблюдение поток звука к серверу server.
func (f *voiceFlows) Watch(server netip.AddrPort, clientPort uint16, tuner *voiceTuner) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.active[server]; ok || len(f.active) >= voiceFlowMax || f.ctx.Err() != nil {
		return
	}
	// Порт клиента в фильтре обязателен: проверочные запросы идут на тот же
	// сервер с других портов и в счёт потока попадать не должны.
	filter := fmt.Sprintf("udp and ((outbound and ip.DstAddr == %s and udp.DstPort == %d and udp.SrcPort == %d) or (inbound and ip.SrcAddr == %s and udp.SrcPort == %d and udp.DstPort == %d)) and not impostor",
		server.Addr(), server.Port(), clientPort, server.Addr(), server.Port(), clientPort)
	handle, err := f.open(filter)
	if err != nil {
		f.logger.Warn("поток звука Discord: наблюдение не запущено", "адрес", server.String(), "ошибка", err)
		return
	}
	var lastOut atomic.Int64
	lastOut.Store(time.Now().UnixNano())
	stop := startPacketCapture(f.ctx, handle, func(ctx context.Context) {
		runVoiceFlow(ctx, handle, server, tuner, &lastOut, func() { f.probe(server, tuner) }, f.logger)
	})
	f.active[server] = stop
	go func() {
		tick := time.NewTicker(voiceFlowIdle / 3)
		defer tick.Stop()
		for f.ctx.Err() == nil && time.Since(time.Unix(0, lastOut.Load())) < voiceFlowIdle {
			<-tick.C
		}
		stop()
		f.mu.Lock()
		delete(f.active, server)
		f.mu.Unlock()
	}()
}

func runVoiceFlow(ctx context.Context, conn quicConn, server netip.AddrPort, tuner *voiceTuner, lastOut *atomic.Int64, onDead func(), logger *slog.Logger) {
	state := newVoiceFlowState(time.Now())
	recipe := tuner.recipe().name
	lastReport := time.Now()
	logger.Info("поток звука Discord: наблюдение запущено", "адрес", server.String(), "способ", recipe)
	defer func() {
		logger.Info("поток звука Discord: наблюдение снято", "адрес", server.String(), "пакетов_клиента", state.out, "пакетов_сервера", state.in)
	}()
	for {
		pkt, err := conn.Recv()
		if err != nil {
			return
		}
		now := time.Now()
		inbound := pkt.Dir == core.DirectionInbound
		if !inbound {
			lastOut.Store(now.UnixNano())
		}
		if err := conn.Send(pkt); err != nil {
			logger.Warn("поток звука Discord: пакет не отправлен", "ошибка", err)
		}
		switch state.packet(inbound, now) {
		case voiceFlowAlive:
			if tuner.flowAlive(recipe) {
				logger.Info("поток звука Discord: звук от сервера идёт, способ закреплён", "способ", recipe, "адрес", server.String())
			}
		case voiceFlowDead:
			logger.Warn("поток звука Discord: клиент шлёт звук, а сервер молчит", "способ", recipe, "адрес", server.String(),
				"пакетов_клиента", state.out, "пакетов_сервера", state.in)
			if onDead != nil {
				onDead()
			}
		}
		if now.Sub(lastReport) >= voiceFlowReport {
			logger.Info("поток звука Discord: сводка", "адрес", server.String(), "способ", recipe, "пакетов_клиента", state.out, "пакетов_сервера", state.in)
			lastReport = now
		}
		if ctx.Err() != nil {
			return
		}
	}
}

// probe проверяет все способы на сервере server своими запросами и переводит
// клиент на первый, с которым поток не глохнет.
func (f *voiceFlows) probe(server netip.AddrPort, tuner *voiceTuner) {
	if f.local != nil && f.local.disable() {
		f.logger.Warn("голос Discord: с местным ответом IP discovery звук от сервера тоже не пошёл, местный ответ выключен", "адрес", server.String())
	}
	f.mu.Lock()
	if f.probing || time.Since(f.probed) < voiceTuneRest {
		f.mu.Unlock()
		return
	}
	f.probing, f.probed = true, time.Now()
	f.mu.Unlock()
	go func() {
		defer func() {
			f.mu.Lock()
			f.probing = false
			f.mu.Unlock()
		}()
		results := f.probes.run(f.ctx, server)
		if f.ctx.Err() != nil {
			return
		}
		summary, best, verdict := voiceProbeVerdict(results)
		switch verdict {
		case voiceProbeFound:
			tuner.adopt(best)
			f.logger.Info("проверка способов голоса Discord: найден способ, с которым поток не глохнет; клиент переподключается",
				"способ", best, "итог", summary, "адрес", server.String())
			if reconnect := voiceReconnect.Load(); reconnect != nil {
				(*reconnect)()
			}
		case voiceProbeAllPass:
			f.logger.Warn("проверка способов голоса Discord: запросы проходят на любом способе, а звук клиента нет — режется не открытие потока",
				"итог", summary, "адрес", server.String())
		case voiceProbeNoReply:
			f.logger.Warn("проверка способов голоса Discord: сервер не ответил ни на один проверочный запрос, вывода нет",
				"итог", summary, "адрес", server.String())
		default:
			f.logger.Warn("проверка способов голоса Discord: поток глохнет на каждом способе",
				"итог", summary, "адрес", server.String())
		}
	}()
}
