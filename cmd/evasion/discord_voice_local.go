package main

import (
	"context"
	"crypto/rand"
	"net/netip"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/discordvoice"
	"github.com/fitting-1c/evasion/internal/windivert"
)

// Проверка способов показала: любой поток к голосовому серверу глохнет через
// секунду после первого ответа IP discovery, чем бы поток ни открывался. Ответ
// сервера (тип 0x0002 с адресом клиента открытым текстом) — единственное, что
// есть во всех этих потоках. Поэтому в потоке клиента этого обмена быть не
// должно: внешний адрес узнаётся отдельным, «жертвенным» потоком с другого
// порта, а клиенту на его запрос отвечает сам Evasion.
//
// Это возможно, только когда NAT сохраняет номер порта: тогда внешний порт
// потока клиента равен его местному порту. Иначе запрос идёт как раньше.
const (
	voiceLocalScoutWait = 1500 * time.Millisecond
	voiceLocalKeep      = 10 * time.Minute // сколько верить найденному внешнему адресу
	voiceLocalRetry     = 30 * time.Second // пауза после неудачной разведки
	voiceLocalCovers    = 3
)

type voiceLocalMode uint8

const (
	voiceLocalUnknown voiceLocalMode = iota
	voiceLocalAnswer                 // Evasion отвечает клиенту сам
	voiceLocalDirect                 // запрос идёт на сервер как раньше
)

type voiceLocal struct {
	ctx    context.Context
	probes *voiceProbes
	scout  func(ctx context.Context, server netip.AddrPort) (ext netip.Addr, extPort, localPort uint16, err error)

	mu       sync.Mutex
	mode     voiceLocalMode
	ext      netip.Addr
	at       time.Time
	scouting bool
	note     string // что записать в журнал при следующем пакете
	opened   map[voiceLocalFlow]time.Time
	disabled bool
}

type voiceLocalFlow struct {
	server netip.AddrPort
	port   uint16
}

func newVoiceLocal(ctx context.Context, probes *voiceProbes) *voiceLocal {
	l := &voiceLocal{ctx: ctx, probes: probes, opened: make(map[voiceLocalFlow]time.Time)}
	l.scout = l.scoutUDP
	return l
}

// scoutUDP узнаёт внешний адрес отдельным потоком. Перед его запросом цикл
// десинка ставит нулевые датаграммы: с ними сервер в проверке отвечал.
func (l *voiceLocal) scoutUDP(ctx context.Context, server netip.AddrPort) (netip.Addr, uint16, uint16, error) {
	conn, port, err := l.probes.dial(server)
	if err != nil {
		return netip.Addr{}, 0, 0, err
	}
	defer conn.Close()
	l.probes.register(port, voiceRecipe{name: "cover-zero", cover: voiceCoverZero, repeats: voiceDecoyRepeats})
	defer l.probes.release(port)
	request := make([]byte, 74)
	request[1], request[3] = 0x01, 70
	if _, err := rand.Read(request[4:8]); err != nil {
		return netip.Addr{}, 0, 0, err
	}
	deadline := time.Now().Add(voiceLocalScoutWait)
	buf := make([]byte, 256)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		if _, err := conn.Write(request); err != nil {
			return netip.Addr{}, 0, 0, err
		}
		_ = conn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		for {
			n, err := conn.Read(buf)
			if err != nil {
				break
			}
			if ext, extPort, ok := discordvoice.ParseDiscoveryReply(buf[:n]); ok {
				return ext, extPort, port, nil
			}
		}
	}
	return netip.Addr{}, 0, 0, context.DeadlineExceeded
}

// decide сообщает, как поступить с запросом клиента к server. При
// voiceLocalUnknown запрос следует придержать: клиент его повторит.
func (l *voiceLocal) decide(server netip.AddrPort, now time.Time) (mode voiceLocalMode, ext netip.Addr, note string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	note, l.note = l.note, ""
	if l.disabled {
		return voiceLocalDirect, netip.Addr{}, note
	}
	if l.mode != voiceLocalUnknown && now.Sub(l.at) < l.keep() {
		return l.mode, l.ext, note
	}
	if !l.scouting {
		l.scouting = true
		go l.run(server)
	}
	return voiceLocalUnknown, netip.Addr{}, note
}

func (l *voiceLocal) keep() time.Duration {
	if l.mode == voiceLocalAnswer {
		return voiceLocalKeep
	}
	return voiceLocalRetry
}

func (l *voiceLocal) run(server netip.AddrPort) {
	ext, extPort, localPort, err := l.scout(l.ctx, server)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.scouting, l.at = false, time.Now()
	switch {
	case err != nil:
		l.mode, l.note = voiceLocalDirect, "разведка внешнего адреса не удалась, запрос клиента идёт на сервер"
	case extPort != localPort:
		l.mode, l.note = voiceLocalDirect, "NAT меняет номер порта, местный ответ невозможен, запрос клиента идёт на сервер"
	default:
		l.mode, l.ext, l.note = voiceLocalAnswer, ext, "внешний адрес найден отдельным потоком, клиенту отвечает Evasion"
	}
}

// disable выключает местный ответ: с ним звук тоже не пошёл.
func (l *voiceLocal) disable() (was bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	was = !l.disabled && l.mode == voiceLocalAnswer
	l.disabled = true
	return was
}

// answer собирает пакеты вместо запроса клиента pkt: наружу — нулевые
// датаграммы, открывающие NAT для потока клиента (только в первый раз), внутрь
// — ответ с внешним адресом.
func (l *voiceLocal) answer(pkt capture.Packet, server netip.AddrPort, clientPort uint16, ext netip.Addr, now time.Time) (out []capture.Packet, ok bool) {
	payload, _, hasPayload := voiceUDPPayload(pkt)
	if !hasPayload {
		return nil, false
	}
	reply, built := discordvoice.DiscoveryReply(payload, ext, clientPort)
	if !built {
		return nil, false
	}
	raw, err := discordvoice.BuildLocalReply(pkt.Data, reply)
	if err != nil {
		return nil, false
	}
	inward, isInward := voiceInward(pkt.Reinject)
	if !isInward {
		return nil, false
	}
	flow := voiceLocalFlow{server: server, port: clientPort}
	l.mu.Lock()
	last, seen := l.opened[flow]
	l.opened[flow] = now
	for f, at := range l.opened {
		if now.Sub(at) > voiceFlowIdle {
			delete(l.opened, f)
		}
	}
	l.mu.Unlock()
	if !seen || now.Sub(last) > voiceFlowIdle {
		out = append(out, buildVoiceCoversOf(pkt, voiceCoverZero, voiceLocalCovers)...)
	}
	return append(out, capture.Packet{Data: raw, Dir: core.DirectionInbound, Reinject: inward}), true
}

// voiceInward — адрес реинъекции для пакета, собранного навстречу исходящему.
var voiceInward = func(reinject any) (any, bool) {
	addr, ok := reinject.(windivert.Address)
	if !ok {
		return nil, false
	}
	return addr.Inbound(), true
}
