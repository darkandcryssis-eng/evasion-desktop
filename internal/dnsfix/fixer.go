package dnsfix

import (
	"context"
	"encoding/binary"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/fitting-1c/evasion/internal/capture"
	"golang.org/x/net/dns/dnsmessage"
)

// maxInflight — сколько имён одновременно может ждать ответа DoH. Сверх этого
// запросы проходят к провайдеру как есть.
const maxInflight = 64

// Fixer решает судьбу перехваченных DNS-запросов.
type Fixer struct {
	Match    Matcher
	Resolver *Resolver
	// Send возвращает пакет в стек (исходный запрос или собранный ответ).
	Send func(capture.Packet) error
	// Inbound превращает адрес реинъекции исходящего пакета во входящий
	// (тот же интерфейс). false — бэкенд так не умеет, подмена отключается.
	Inbound func(reinject any) (any, bool)
	Logger  *slog.Logger
	// TTL ответа приложению, секунд.
	TTL uint32

	mu       sync.Mutex
	inflight map[string][]waiting
	bindings chan struct{}

	answered, passedLate, failures atomic.Int64
}

type waiting struct {
	data             []byte
	reinject, inward any
}

// Stats — сколько ответов подменено, сколько запросов ушло к провайдеру после
// неудачи DoH и сколько раз DoH не ответил.
func (f *Fixer) Stats() (answered, passedLate, failures int64) {
	return f.answered.Load(), f.passedLate.Load(), f.failures.Load()
}

// Handle обрабатывает исходящий пакет. true — пакет забран (ответ отправлен или
// будет отправлен), false — вызывающий пропускает его как есть.
func (f *Fixer) Handle(ctx context.Context, pkt capture.Packet) bool {
	q, err := ParsePacket(pkt.Data)
	if err != nil || q.Question.Class != classIN || !f.Match.Match(q.Question.Name) {
		return false
	}
	inward, ok := f.Inbound(pkt.Reinject)
	if !ok {
		return false
	}
	name := q.Question.Name
	if q.Question.Type != TypeA && q.Question.Type != TypeAAAA {
		if (q.Question.Type != TypeHTTPS && q.Question.Type != TypeSVCB) || f.Resolver.Exchange == nil {
			return false
		}
		f.mu.Lock()
		if f.bindings == nil {
			f.bindings = make(chan struct{}, maxInflight)
		}
		f.mu.Unlock()
		select {
		case f.bindings <- struct{}{}:
		default:
			return false
		}
		data := append([]byte(nil), pkt.Data...)
		go f.relayBinding(ctx, waiting{data: data, reinject: pkt.Reinject, inward: inward})
		return true
	}
	data := append([]byte(nil), pkt.Data...) // буфер приёма живёт до следующего Recv
	if addrs, ok := f.Resolver.Cached(name); ok {
		f.reply(data, inward, addrs)
		return true
	}
	f.mu.Lock()
	if f.inflight == nil {
		f.inflight = map[string][]waiting{}
	}
	queue, busy := f.inflight[name]
	if !busy && len(f.inflight) >= maxInflight {
		f.mu.Unlock()
		return false
	}
	f.inflight[name] = append(queue, waiting{data: data, reinject: pkt.Reinject, inward: inward})
	f.mu.Unlock()
	if !busy {
		go f.resolve(ctx, name)
	}
	return true
}

func (f *Fixer) relayBinding(ctx context.Context, w waiting) {
	defer func() { <-f.bindings }()
	q, err := ParsePacket(w.data)
	if err != nil {
		return
	}
	answer, err := f.Resolver.Exchange(ctx, q.Payload)
	if err != nil {
		f.failures.Add(1)
		f.passedLate.Add(1)
		_ = f.Send(capture.Packet{Data: w.data, Reinject: w.reinject})
		return
	}
	// Indicate truncation rather than injecting a datagram larger than the
	// client's advertised UDP payload.
	if len(answer) > 512 {
		maxSize := 512
		var query dnsmessage.Message
		if query.Unpack(q.Payload) == nil {
			for _, rr := range query.Additionals {
				if rr.Header.Type == dnsmessage.TypeOPT {
					maxSize = max(maxSize, int(rr.Header.Class))
					break
				}
			}
		}
		if len(answer) > min(maxSize, 1232) {
			answer = BuildResponse(q.Payload, q.Question, nil, 0)
			binary.BigEndian.PutUint16(answer[2:], binary.BigEndian.Uint16(answer[2:])|0x0200)
		}
	}
	f.sendReply(q, answer, w.inward)
}

func (f *Fixer) resolve(ctx context.Context, name string) {
	addrs, err := f.Resolver.Resolve(ctx, name)
	f.mu.Lock()
	queue := f.inflight[name]
	delete(f.inflight, name)
	f.mu.Unlock()
	if err != nil {
		f.failures.Add(1)
		if f.Logger != nil && f.failures.Load() <= 5 {
			f.Logger.Warn("DNS YouTube: DoH не ответил, запрос ушёл провайдеру", "имя", name, "err", err)
		}
		for _, w := range queue {
			f.passedLate.Add(1)
			_ = f.Send(capture.Packet{Data: w.data, Reinject: w.reinject})
		}
		return
	}
	for _, w := range queue {
		f.reply(w.data, w.inward, addrs)
	}
}

func (f *Fixer) reply(data []byte, inward any, addrs []netip.Addr) {
	q, err := ParsePacket(data)
	if err != nil {
		return
	}
	ttl := f.TTL
	if ttl == 0 {
		ttl = 60
	}
	answer := BuildResponse(q.Payload, q.Question, addrs, ttl)
	f.sendReply(q, answer, inward)
}

func (f *Fixer) sendReply(q Query, answer []byte, inward any) {
	// Счётчик растёт до отправки: получатель ответа может сразу спросить
	// Stats, а неудачная отправка его откатывает.
	f.answered.Add(1)
	if err := f.Send(capture.Packet{Data: q.Reply(answer), Reinject: inward}); err != nil {
		f.answered.Add(-1)
	}
}
