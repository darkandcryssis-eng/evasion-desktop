package main

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/iplist"
)

// Пока звонок Telegram идёт через WARP, перехват ловит только UDP с сокетов
// самого Telegram и UDP к адресам Telegram. Пакеты игр и других программ
// остаются в ядре и не ждут очереди звонка.
const (
	telegramCallCaptureEvery    = 250 * time.Millisecond
	telegramCallCaptureMaxPorts = 64
)

// telegramUDPPortLister отдаёт локальные UDP-порты процессов Telegram.
type telegramUDPPortLister interface {
	TelegramUDPPorts() []uint16
}

var errTelegramCaptureStopped = errors.New("перехват звонка Telegram остановлен")

// Драйвер сравнивает на больше-меньше только адреса IPv4, поэтому диапазоны
// IPv6 сюда не входят: сокеты самого Telegram ловятся по портам.
var telegramCallDestinations = func() string {
	parts := make([]string, 0, len(telegramCallPrefixes))
	for _, p := range telegramCallPrefixes {
		if p.Addr().Is4() {
			parts = append(parts, p.String())
		}
	}
	set, err := iplist.Parse(strings.Join(parts, "\n"))
	if err != nil {
		panic(err)
	}
	return set.DestinationFilter()
}()

// telegramCallCaptureFilter сужает base до сокетов Telegram и адресов
// Telegram. Сокетов сверх лимита фильтра драйвера в нём нет: весь UDP
// машины перехват не ловит никогда.
func telegramCallCaptureFilter(base string, ports []uint16) string {
	ports = slices.Clone(ports)
	slices.Sort(ports)
	ports = slices.Compact(ports)
	ports = slices.DeleteFunc(ports, func(p uint16) bool { return p == 0 })
	if len(ports) > telegramCallCaptureMaxPorts {
		ports = ports[:telegramCallCaptureMaxPorts]
	}
	parts := []string{telegramCallDestinations}
	for _, p := range ports {
		parts = append(parts, "udp.SrcPort == "+strconv.Itoa(int(p)))
	}
	return base + " and (" + strings.Join(parts, " or ") + ")"
}

// tgPortCapture — перехват звонка, фильтр которого следует за сокетами
// Telegram. При новом сокете открывается новый перехват, старый дочитывает
// свою очередь, поэтому при смене фильтра пакеты не теряются.
type tgPortCapture struct {
	base  string
	ports func() []uint16
	open  func(string) (tgTunnelConn, error)

	pkts   chan capture.Packet
	stop   chan struct{}
	done   chan struct{}
	closed chan struct{}

	mu      sync.Mutex
	current tgTunnelConn
	filter  string
	readers int
	shut    bool
	handles []tgTunnelConn
	once    sync.Once
	stopped sync.Once
	closing sync.Once
	watch   sync.WaitGroup
}

func newTelegramPortCapture(base string, ports func() []uint16, open func(string) (tgTunnelConn, error), every time.Duration) (*tgPortCapture, error) {
	c := &tgPortCapture{base: base, ports: ports, open: open, pkts: make(chan capture.Packet), stop: make(chan struct{}), done: make(chan struct{}), closed: make(chan struct{})}
	filter := telegramCallCaptureFilter(base, ports())
	h, err := open(filter)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.adoptLocked(h, filter)
	c.mu.Unlock()
	c.watch.Add(1)
	go c.follow(every)
	return c, nil
}

func (c *tgPortCapture) adoptLocked(h tgTunnelConn, filter string) {
	c.current, c.filter = h, filter
	c.handles = append(c.handles, h)
	c.readers++
	go c.read(h)
}

func (c *tgPortCapture) read(h tgTunnelConn) {
	for {
		p, err := h.Recv()
		if err != nil {
			break
		}
		select {
		case c.pkts <- p:
			continue
		case <-c.closed:
		}
		break
	}
	c.mu.Lock()
	c.readers--
	if h == c.current {
		// Действующий перехват остановился: звонку больше не на чем работать.
		c.shut = true
	} else {
		c.forgetLocked(h)
		_ = h.Close()
	}
	finished := c.shut && c.readers == 0
	c.mu.Unlock()
	if finished {
		c.once.Do(func() { close(c.done) })
	}
}

func (c *tgPortCapture) forgetLocked(h tgTunnelConn) {
	if i := slices.Index(c.handles, h); i >= 0 {
		c.handles = slices.Delete(c.handles, i, i+1)
	}
}

func (c *tgPortCapture) follow(every time.Duration) {
	defer c.watch.Done()
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-tick.C:
		}
		c.refresh()
	}
}

func (c *tgPortCapture) refresh() {
	filter := telegramCallCaptureFilter(c.base, c.ports())
	c.mu.Lock()
	same := c.shut || filter == c.filter
	c.mu.Unlock()
	if same {
		return
	}
	h, err := c.open(filter)
	if err != nil {
		return
	}
	c.mu.Lock()
	if c.shut {
		c.mu.Unlock()
		_ = h.Close()
		return
	}
	old := c.current
	c.adoptLocked(h, filter)
	c.mu.Unlock()
	if old.ShutdownReceive() != nil {
		_ = old.Close()
	}
}

func (c *tgPortCapture) Recv() (capture.Packet, error) {
	select {
	case p := <-c.pkts:
		return p, nil
	case <-c.done:
		select {
		case p := <-c.pkts:
			return p, nil
		default:
		}
		return capture.Packet{}, errTelegramCaptureStopped
	}
}

func (c *tgPortCapture) Send(p capture.Packet) error {
	c.mu.Lock()
	h := c.current
	c.mu.Unlock()
	return h.Send(p)
}

func (c *tgPortCapture) stopFollowing() {
	c.stopped.Do(func() { close(c.stop) })
	c.watch.Wait()
}

func (c *tgPortCapture) ShutdownReceive() error {
	c.stopFollowing()
	c.mu.Lock()
	c.shut = true
	h := c.current
	c.mu.Unlock()
	return h.ShutdownReceive()
}

func (c *tgPortCapture) Close() error {
	c.stopFollowing()
	c.closing.Do(func() { close(c.closed) })
	c.mu.Lock()
	c.shut = true
	handles := slices.Clone(c.handles)
	c.mu.Unlock()
	var first error
	for _, h := range handles {
		if err := h.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}
