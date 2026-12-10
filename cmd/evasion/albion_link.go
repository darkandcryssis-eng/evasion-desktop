package main

import (
	"context"
	"net"
	"os"
	"sync"
	"time"
)

const (
	// albionReplayWindow — сколько живёт пакет без ответа в буфере. Больше
	// времени обнаружения срыва (около 4,5 с) и быстрого подъёма туннеля:
	// иначе пакет, с которого началось молчание, до нового туннеля не дожил бы.
	albionReplayWindow = 10 * time.Second
	// albionReplyGrace — пакеты моложе этого ответ сервера из буфера не
	// убирает: ответ пришёл на более ранний пакет, а эти могли не дойти.
	albionReplyGrace   = time.Second
	albionReplayLimit  = 96 // пакетов без ответа на один поток
	albionInboundQueue = 512
)

// albionTunnel — то, что каналу Albion нужно от туннеля.
type albionTunnel interface {
	ListenUDP(ipv6 bool) (net.PacketConn, error)
	ProbeUDP(ctx context.Context) error
	Endpoint() string
	Close() error
}

// albionLink держит игровые UDP-потоки поверх сменяемого туннеля. Поток
// клиента не закрывается, когда туннель меняют: его сокет переоткрывается в
// новом туннеле, а пакеты, на которые сервер ещё не ответил, уходят повторно.
type albionLink struct {
	mu    sync.Mutex
	tn    albionTunnel
	conns map[*albionConn]struct{}
	// unanswered — время первого пакета клиента, после которого от серверов
	// ничего не пришло; нулевое — ответы идут или клиент молчит.
	unanswered time.Time
	// quietSince и quietPackets — молчание серверов по факту: когда клиент
	// начал слать без единого ответа и сколько пакетов ушло. Проверка туннеля
	// их не сбрасывает, только ответ сервера.
	quietSince   time.Time
	quietPackets int
	// lastReply — когда от сервера последний раз пришёл пакет.
	lastReply time.Time
}

func newAlbionLink(tn albionTunnel) *albionLink {
	return &albionLink{tn: tn, conns: map[*albionConn]struct{}{}}
}

func (l *albionLink) tunnel() albionTunnel {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.tn
}

// ListenUDP открывает поток, переживающий смену туннеля.
func (l *albionLink) ListenUDP(ipv6 bool) (net.PacketConn, error) {
	c := &albionConn{link: l, ipv6: ipv6, in: make(chan albionDatagram, albionInboundQueue), done: make(chan struct{})}
	l.mu.Lock()
	defer l.mu.Unlock()
	// Ошибка не возвращается: сокет появится при следующей смене туннеля,
	// а пакеты до тех пор лежат в буфере.
	if pc, err := l.tn.ListenUDP(ipv6); err == nil {
		c.attach(pc)
	}
	l.conns[c] = struct{}{}
	return c, nil
}

// stalled сообщает, что клиент шлёт пакеты дольше d и не получает ответов.
func (l *albionLink) stalled(d time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return !l.unanswered.IsZero() && time.Since(l.unanswered) >= d
}

// silence сообщает, сколько времени и пакетов клиент шлёт без ответов.
func (l *albionLink) silence() (time.Duration, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.quietSince.IsZero() {
		return 0, 0
	}
	return time.Since(l.quietSince), l.quietPackets
}

// answered отмечает ответ сервера (или начало нового отсчёта молчания).
func (l *albionLink) answered() {
	l.mu.Lock()
	l.unanswered, l.quietSince, l.quietPackets = time.Time{}, time.Time{}, 0
	l.mu.Unlock()
}

// replied отмечает пакет от сервера.
func (l *albionLink) replied() {
	l.mu.Lock()
	l.lastReply = time.Now()
	l.unanswered, l.quietSince, l.quietPackets = time.Time{}, time.Time{}, 0
	l.mu.Unlock()
}

// repliedSince сообщает, что сервер ответил позже t.
func (l *albionLink) repliedSince(t time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lastReply.After(t)
}

// rearm начинает отсчёт молчания заново: туннель проверен и жив, значит
// молчит сам сервер.
func (l *albionLink) rearm() {
	l.mu.Lock()
	l.unanswered = time.Time{}
	l.mu.Unlock()
}

// swap переводит все потоки на новый туннель и закрывает прежний. Возвращает
// число повторно отправленных пакетов.
func (l *albionLink) swap(tn albionTunnel) int {
	l.mu.Lock()
	old := l.tn
	l.tn = tn
	l.unanswered = time.Time{}
	replayed := 0
	for c := range l.conns {
		pc, err := tn.ListenUDP(c.ipv6)
		if err != nil {
			pc = nil
		}
		replayed += c.reattach(pc)
	}
	l.mu.Unlock()
	_ = old.Close()
	return replayed
}

func (l *albionLink) close() {
	l.mu.Lock()
	conns := make([]*albionConn, 0, len(l.conns))
	for c := range l.conns {
		conns = append(conns, c)
	}
	tn := l.tn
	l.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	_ = tn.Close()
}

type albionDatagram struct {
	data []byte
	from net.Addr
}

type albionSent struct {
	data []byte
	to   net.Addr
	at   time.Time
}

// albionConn — UDP-сокет потока. Порядок блокировок: link.mu, затем mu.
type albionConn struct {
	link *albionLink
	ipv6 bool
	in   chan albionDatagram
	done chan struct{}

	mu       sync.Mutex
	cur      net.PacketConn
	pending  []albionSent
	deadline time.Time
	closed   bool
}

func (c *albionConn) attach(pc net.PacketConn) {
	c.mu.Lock()
	c.cur = pc
	c.mu.Unlock()
	go c.pump(pc)
}

// reattach меняет сокет и повторяет пакеты, оставшиеся без ответа.
func (c *albionConn) reattach(pc net.PacketConn) int {
	c.mu.Lock()
	old := c.cur
	c.cur = pc
	if c.closed {
		c.cur = nil
	}
	var replay []albionSent
	now := time.Now()
	for _, s := range c.pending {
		if now.Sub(s.at) <= albionReplayWindow {
			replay = append(replay, s)
		}
	}
	closed := c.closed
	c.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	if pc == nil {
		return 0
	}
	if closed {
		_ = pc.Close()
		return 0
	}
	go c.pump(pc)
	for _, s := range replay {
		_, _ = pc.WriteTo(s.data, s.to)
	}
	return len(replay)
}

func (c *albionConn) pump(pc net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		c.mu.Lock()
		c.pending = albionFresh(c.pending, time.Now().Add(-albionReplyGrace))
		c.mu.Unlock()
		c.link.replied()
		select {
		case c.in <- albionDatagram{append([]byte(nil), buf[:n]...), from}:
		case <-c.done:
			return
		default: // клиент не успевает читать: лишнее теряется, как в обычном UDP
		}
	}
}

// albionFresh оставляет пакеты, отправленные после since.
func albionFresh(sent []albionSent, since time.Time) []albionSent {
	for len(sent) > 0 && !sent[0].at.After(since) {
		sent = sent[1:]
	}
	return sent
}

func (c *albionConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.mu.Lock()
	deadline := c.deadline
	c.mu.Unlock()
	var expire <-chan time.Time
	if !deadline.IsZero() {
		t := time.NewTimer(time.Until(deadline))
		defer t.Stop()
		expire = t.C
	}
	select {
	case d := <-c.in:
		return copy(p, d.data), d.from, nil
	case <-c.done:
		return 0, nil, net.ErrClosed
	case <-expire:
		return 0, nil, os.ErrDeadlineExceeded
	}
}

// WriteTo не возвращает ошибок туннеля: пакет остаётся в буфере и уйдёт
// повторно после смены туннеля, поток игры при этом не рвётся.
func (c *albionConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	now := time.Now()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	for len(c.pending) > 0 && (len(c.pending) >= albionReplayLimit || now.Sub(c.pending[0].at) > albionReplayWindow) {
		c.pending = c.pending[1:]
	}
	c.pending = append(c.pending, albionSent{append([]byte(nil), p...), addr, now})
	cur := c.cur
	c.mu.Unlock()

	c.link.mu.Lock()
	if c.link.unanswered.IsZero() {
		c.link.unanswered = now
	}
	if c.link.quietSince.IsZero() {
		c.link.quietSince = now
	}
	c.link.quietPackets++
	c.link.mu.Unlock()
	if cur != nil {
		_, _ = cur.WriteTo(p, addr)
	}
	return len(p), nil
}

func (c *albionConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	cur := c.cur
	c.cur = nil
	close(c.done)
	c.mu.Unlock()
	if cur != nil {
		_ = cur.Close()
	}
	c.link.mu.Lock()
	delete(c.link.conns, c)
	c.link.mu.Unlock()
	return nil
}

func (c *albionConn) LocalAddr() net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cur != nil {
		return c.cur.LocalAddr()
	}
	return &net.UDPAddr{}
}

func (c *albionConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }

func (c *albionConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return nil
}

func (*albionConn) SetWriteDeadline(time.Time) error { return nil }
