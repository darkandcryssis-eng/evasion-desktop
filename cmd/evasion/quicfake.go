package main

import (
	"crypto/rand"
	"math/big"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/discordvoice"
	"github.com/fitting-1c/evasion/internal/packet"
	"github.com/fitting-1c/evasion/internal/quic"
)

var quicFakeHosts = [...]string{"www.google.com", "www.gstatic.com", "fonts.googleapis.com"}

const (
	// quicFakeTTL — подделка доходит до фильтра провайдера и умирает раньше
	// сервера, как подделки голоса.
	quicFakeTTL = voiceDecoyTTL
	// quicFakeGrace — за это время рукопожатие QUIC обязано пройти. Клиент,
	// который всё ещё шлёт Initial, ответа не получил.
	quicFakeGrace = 2 * time.Second
	// quicFakeRest — на сколько после неудачи возвращается блокировка QUIC.
	quicFakeRest = 10 * time.Minute
	quicFakeIdle = 2 * time.Minute
	quicFakeMax  = 4096
)

type quicFakeVerdict int

const (
	quicFakePass  quicFakeVerdict = iota // пропустить как есть
	quicFakeCover                        // новый поток: подделка, затем пакет
	quicFakeDrop                         // блокировка: браузер уйдёт на TCP
)

// quicFake ведёт потоки QUIC к YouTube в режиме подделки. Если рукопожатие с
// подделкой не проходит, режим на quicFakeRest уступает прежней блокировке:
// видео не должно зависеть от приёма, который в этой сети не работает.
type quicFake struct {
	flows      map[quicFlowID]*quicFakeFlow
	blockUntil time.Time
	lastSweep  time.Time
}

type quicFakeFlow struct {
	first, seen time.Time
	failed      bool
}

func newQUICFake() *quicFake { return &quicFake{flows: map[quicFlowID]*quicFakeFlow{}} }

// quicInitial сообщает, что датаграмма начинается с пакета Initial QUIC v1 или v2.
func quicInitial(payload []byte) bool {
	_, ok := quic.IsClientInitial(payload)
	return ok
}

// step решает судьбу датаграммы потока YouTube. failed — рукопожатие потока
// только что признано несостоявшимся.
func (f *quicFake) step(key quicFlowID, initial bool, now time.Time) (verdict quicFakeVerdict, failed bool) {
	if now.Sub(f.lastSweep) >= time.Second {
		f.lastSweep = now
		for k, fl := range f.flows {
			if now.Sub(fl.seen) > quicFakeIdle {
				delete(f.flows, k)
			}
		}
	}
	fl := f.flows[key]
	if fl == nil {
		// Блокировка касается только новых потоков; идущее видео не рвётся.
		if now.Before(f.blockUntil) || len(f.flows) >= quicFakeMax {
			return quicFakeDrop, false
		}
		f.flows[key] = &quicFakeFlow{first: now, seen: now}
		return quicFakeCover, false
	}
	fl.seen = now
	if fl.failed {
		return quicFakeDrop, false
	}
	if initial && now.Sub(fl.first) > quicFakeGrace {
		fl.failed = true
		f.blockUntil = now.Add(quicFakeRest)
		return quicFakeDrop, true
	}
	return quicFakePass, false
}

// quicFakePacket собирает подделку для потока pkt: настоящий по виду Initial с
// посторонним именем и коротким TTL.
func quicFakePacket(pkt capture.Packet) (capture.Packet, bool) {
	dcid := make([]byte, 8)
	if _, err := rand.Read(dcid); err != nil {
		return capture.Packet{}, false
	}
	version := quic.Version1
	if d, err := packet.Dissect(pkt.Data); err == nil {
		if pl, ok := d.Payload(pkt.Data); ok {
			if v, ok := quic.IsClientInitial(pl); ok {
				version = v
			}
		}
	}
	variant, _ := rand.Int(rand.Reader, big.NewInt(int64(len(quicFakeHosts))))
	initial, ok := quic.BuildClientInitialForVersion(version, quicFakeHosts[variant.Int64()], dcid)
	if !ok {
		return capture.Packet{}, false
	}
	data, err := discordvoice.BuildCover(pkt.Data, initial, quicFakeTTL)
	if err != nil {
		return capture.Packet{}, false
	}
	return capture.Packet{Data: data, Dir: pkt.Dir, Reinject: pkt.Reinject}, true
}
