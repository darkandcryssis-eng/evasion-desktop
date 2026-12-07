// Package wssize занижает окно приёма, которое сервер объявляет в SYN-ACK.
//
// Клиентский стек не отправит больше объявленного окна, поэтому ClientHello
// уходит несколькими сегментами, и DPI, не собирающий поток, имени целиком не
// видит. Окно в SYN-ACK не масштабируется (RFC 7323), а первый же ACK сервера
// объявляет настоящее окно, так что скорость соединения после рукопожатия не
// страдает и возвращать окно отдельной правкой не нужно.
package wssize

import (
	"net/netip"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/internal/packet"
)

const (
	flagRST = 0x04
	flagSYN = 0x02
	flagACK = 0x10

	// resetWindow — RST в течение этого срока после зажатого SYN-ACK
	// считается ответом сервера на дробление.
	resetWindow = 10 * time.Second
	// excludeFor — сколько адрес, сбросивший зажатое соединение, обходится
	// без зажима.
	excludeFor = 10 * time.Minute
	capacity   = 4096
)

// Clamp — правило зажима окна. Безопасен для одновременного вызова.
type Clamp struct {
	window uint16
	match  func(netip.Addr) bool
	now    func() time.Time

	mu       sync.Mutex
	clamped  map[netip.Addr]time.Time
	excluded map[netip.Addr]time.Time
}

// New создаёт зажим до window байт. match отбирает адреса серверов; nil —
// все адреса.
func New(window uint16, match func(netip.Addr) bool) *Clamp {
	return &Clamp{
		window:   max(window, 1),
		match:    match,
		now:      time.Now,
		clamped:  make(map[netip.Addr]time.Time),
		excluded: make(map[netip.Addr]time.Time),
	}
}

// Apply занижает окно входящего SYN-ACK в data и пересчитывает контрольные
// суммы. true — пакет изменён; прочие пакеты не трогаются.
func (c *Clamp) Apply(data []byte) bool {
	if c == nil {
		return false
	}
	d, err := packet.Dissect(data)
	if err != nil || d.Protocol != packet.ProtoTCP {
		return false
	}
	tcp, ok := d.TCP(data)
	if !ok || tcp.Flags()&(flagSYN|flagACK|flagRST) != flagSYN|flagACK || tcp.Window() <= c.window {
		return false
	}
	src, ok := source(d, data)
	if !ok || (c.match != nil && !c.match(src)) {
		return false
	}
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if at, ok := c.excluded[src]; ok {
		if now.Sub(at) < excludeFor {
			return false
		}
		delete(c.excluded, src)
	}
	old := tcp.Window()
	tcp.SetWindow(c.window)
	if !d.RecomputeChecksums(data) {
		tcp.SetWindow(old)
		return false
	}
	remember(c.clamped, src, now, resetWindow)
	return true
}

// OnReset сообщает о входящем RST от addr. Если недавно этому адресу зажимали
// окно, адрес на время исключается: сервер не принял дроблёный ClientHello.
func (c *Clamp) OnReset(addr netip.Addr) {
	if c == nil {
		return
	}
	addr = addr.Unmap()
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	at, ok := c.clamped[addr]
	if !ok || now.Sub(at) > resetWindow {
		return
	}
	delete(c.clamped, addr)
	remember(c.excluded, addr, now, excludeFor)
}

// Excluded сообщает, исключён ли addr из зажима.
func (c *Clamp) Excluded(addr netip.Addr) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	at, ok := c.excluded[addr.Unmap()]
	return ok && c.now().Sub(at) < excludeFor
}

// remember пишет отметку времени, удерживая карту в пределах capacity:
// сначала выбрасываются устаревшие записи, при нехватке — новая не пишется.
func remember(m map[netip.Addr]time.Time, addr netip.Addr, now time.Time, ttl time.Duration) {
	if _, ok := m[addr]; !ok && len(m) >= capacity {
		for a, at := range m {
			if now.Sub(at) > ttl {
				delete(m, a)
			}
		}
		if len(m) >= capacity {
			return
		}
	}
	m[addr] = now
}

func source(d packet.Dissection, data []byte) (netip.Addr, bool) {
	var raw []byte
	if h, ok := d.IPv4(data); ok {
		raw = h.Src()
	} else if h, ok := d.IPv6(data); ok {
		raw = h.Src()
	}
	addr, ok := netip.AddrFromSlice(raw)
	return addr.Unmap(), ok
}
