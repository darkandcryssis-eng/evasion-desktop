package main

import (
	"errors"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/windivert"
)

type captureFakeHandle struct {
	filter string
	ch     chan capture.Packet
	once   sync.Once
	mu     sync.Mutex
	sent   []capture.Packet
	closed bool
	shut   bool
}

func newCaptureFakeHandle(filter string) *captureFakeHandle {
	return &captureFakeHandle{filter: filter, ch: make(chan capture.Packet, 16)}
}

func (h *captureFakeHandle) Recv() (capture.Packet, error) {
	p, ok := <-h.ch
	if !ok {
		return capture.Packet{}, errors.New("closed")
	}
	return p, nil
}

func (h *captureFakeHandle) Send(p capture.Packet) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return errors.New("closed")
	}
	h.sent = append(h.sent, p)
	return nil
}

func (h *captureFakeHandle) ShutdownReceive() error {
	h.mu.Lock()
	h.shut = true
	h.mu.Unlock()
	h.once.Do(func() { close(h.ch) })
	return nil
}

func (h *captureFakeHandle) Close() error {
	h.mu.Lock()
	h.closed = true
	h.mu.Unlock()
	h.once.Do(func() { close(h.ch) })
	return nil
}

func (h *captureFakeHandle) state() (sent int, shut, closed bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.sent), h.shut, h.closed
}

type captureOpener struct {
	mu      sync.Mutex
	handles []*captureFakeHandle
	fail    bool
}

func (o *captureOpener) open(filter string) (tgTunnelConn, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.fail {
		return nil, errors.New("open failed")
	}
	h := newCaptureFakeHandle(filter)
	o.handles = append(o.handles, h)
	return h, nil
}

func (o *captureOpener) all() []*captureFakeHandle {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.handles)
}

func (o *captureOpener) setFail(v bool) { o.mu.Lock(); o.fail = v; o.mu.Unlock() }

type capturePorts struct {
	mu    sync.Mutex
	ports []uint16
}

func (p *capturePorts) get() []uint16 { p.mu.Lock(); defer p.mu.Unlock(); return slices.Clone(p.ports) }
func (p *capturePorts) set(v ...uint16) {
	p.mu.Lock()
	p.ports = v
	p.mu.Unlock()
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestTelegramCallCaptureFilterLimitsToTelegram(t *testing.T) {
	f := telegramCallCaptureFilter(telegramCallTunnelFilter, []uint16{50002, 0, 1234, 50002})
	if !strings.HasPrefix(f, telegramCallTunnelFilter+" and (") {
		t.Fatalf("filter does not narrow base: %s", f)
	}
	if !strings.Contains(f, "udp.SrcPort == 1234 or udp.SrcPort == 50002)") || strings.Count(f, "udp.SrcPort == 50002") != 1 || strings.Contains(f, "SrcPort == 0") {
		t.Fatalf("ports not sorted, deduplicated or cleaned: %s", f)
	}
	if !strings.Contains(f, "ip.DstAddr >= 149.154.160.0 and ip.DstAddr <= 149.154.175.255") || strings.Contains(f, "ipv6.DstAddr") {
		t.Fatalf("Telegram destinations missing: %s", f)
	}
	if _, err := windivert.ParseFilter(f); err != nil {
		t.Fatal(err)
	}
	if only := telegramCallCaptureFilter("udp", nil); only != "udp and ("+telegramCallDestinations+")" {
		t.Fatalf("no ports: %s", only)
	}
	many := make([]uint16, telegramCallCaptureMaxPorts+1)
	for i := range many {
		many[i] = uint16(1000 + i)
	}
	capped := telegramCallCaptureFilter(telegramCallTunnelFilter, many)
	if capped != telegramCallCaptureFilter(telegramCallTunnelFilter, many[:telegramCallCaptureMaxPorts]) ||
		!strings.Contains(capped, telegramCallDestinations) || strings.Contains(capped, "udp.SrcPort == "+strconv.Itoa(int(many[len(many)-1]))) {
		t.Fatalf("too many ports must stay narrowed to the first %d, got %d bytes", telegramCallCaptureMaxPorts, len(capped))
	}
	if _, err := windivert.ParseFilter(capped); err != nil {
		t.Fatalf("filter with %d ports: %v", telegramCallCaptureMaxPorts, err)
	}
}

func TestTelegramPortCaptureFollowsSocketsWithoutLoss(t *testing.T) {
	ports := &capturePorts{ports: []uint16{4000}}
	opener := &captureOpener{}
	c, err := newTelegramPortCapture("udp", ports.get, opener.open, 5*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	first := opener.all()[0]
	if !strings.Contains(first.filter, "udp.SrcPort == 4000") {
		t.Fatalf("first filter: %s", first.filter)
	}
	first.ch <- capture.Packet{Data: []byte{1}}
	if p, err := c.Recv(); err != nil || p.Data[0] != 1 {
		t.Fatalf("Recv = %v, %v", p, err)
	}
	// Пакет в очереди старого перехвата должен дойти и после смены фильтра.
	first.ch <- capture.Packet{Data: []byte{2}}
	ports.set(4000, 4001)
	waitFor(t, "filter not rebuilt for the new socket", func() bool { return len(opener.all()) == 2 })
	second := opener.all()[1]
	if !strings.Contains(second.filter, "udp.SrcPort == 4001") {
		t.Fatalf("second filter: %s", second.filter)
	}
	if p, err := c.Recv(); err != nil || p.Data[0] != 2 {
		t.Fatalf("queued packet lost on swap: %v, %v", p, err)
	}
	waitFor(t, "old capture not retired", func() bool { _, shut, closed := first.state(); return shut && closed })
	second.ch <- capture.Packet{Data: []byte{3}}
	p, err := c.Recv()
	if err != nil || p.Data[0] != 3 {
		t.Fatalf("Recv from new capture = %v, %v", p, err)
	}
	if err := c.Send(p); err != nil {
		t.Fatal(err)
	}
	if n, _, _ := second.state(); n != 1 {
		t.Fatalf("send went to %d packets on the current capture", n)
	}
	// Тот же набор портов не пересоздаёт перехват.
	time.Sleep(30 * time.Millisecond)
	if n := len(opener.all()); n != 2 {
		t.Fatalf("unchanged ports reopened capture: %d handles", n)
	}

	second.ch <- capture.Packet{Data: []byte{4}}
	if err := c.ShutdownReceive(); err != nil {
		t.Fatal(err)
	}
	if p, err := c.Recv(); err != nil || p.Data[0] != 4 {
		t.Fatalf("queued packet lost on shutdown: %v, %v", p, err)
	}
	if _, err := c.Recv(); !errors.Is(err, errTelegramCaptureStopped) {
		t.Fatalf("Recv after shutdown = %v", err)
	}
	ports.set(5000)
	time.Sleep(30 * time.Millisecond)
	if n := len(opener.all()); n != 2 {
		t.Fatalf("capture reopened after shutdown: %d handles", n)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, closed := second.state(); !closed {
		t.Fatal("current capture not closed")
	}
}

func TestTelegramPortCaptureKeepsOldFilterWhenReopenFails(t *testing.T) {
	ports := &capturePorts{ports: []uint16{4000}}
	opener := &captureOpener{}
	c, err := newTelegramPortCapture("udp", ports.get, opener.open, 5*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	opener.setFail(true)
	ports.set(4001)
	time.Sleep(30 * time.Millisecond)
	first := opener.all()[0]
	if _, shut, closed := first.state(); shut || closed {
		t.Fatal("working capture dropped after failed reopen")
	}
	first.ch <- capture.Packet{Data: []byte{9}}
	if p, err := c.Recv(); err != nil || p.Data[0] != 9 {
		t.Fatalf("Recv = %v, %v", p, err)
	}
	opener.setFail(false)
	waitFor(t, "capture not reopened after the driver recovered", func() bool { return len(opener.all()) == 2 })
}

func TestTelegramPortCaptureStopsWhenCurrentHandleFails(t *testing.T) {
	opener := &captureOpener{}
	c, err := newTelegramPortCapture("udp", func() []uint16 { return nil }, opener.open, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = opener.all()[0].Close()
	if _, err := c.Recv(); !errors.Is(err, errTelegramCaptureStopped) {
		t.Fatalf("Recv = %v", err)
	}
}

func TestTelegramPortCaptureOpenError(t *testing.T) {
	opener := &captureOpener{fail: true}
	if _, err := newTelegramPortCapture("udp", func() []uint16 { return nil }, opener.open, time.Hour); err == nil {
		t.Fatal("open error not returned")
	}
}

func TestTelegramPortCaptureCloseReleasesBlockedReader(t *testing.T) {
	before := runtime.NumGoroutine()
	opener := &captureOpener{}
	c, err := newTelegramPortCapture("udp", func() []uint16 { return nil }, opener.open, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	h := opener.all()[0]
	h.ch <- capture.Packet{Data: []byte{1}}
	h.ch <- capture.Packet{Data: []byte{2}}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "reader goroutine leaked after Close", func() bool { return runtime.NumGoroutine() <= before })
}

func TestUDPOwnerSnapshotPorts(t *testing.T) {
	s := udpOwnerSnapshot{tg: map[udpEndpoint]bool{
		{addr: netip.MustParseAddr("0.0.0.0"), port: 4000}:  true,
		{addr: netip.MustParseAddr("::"), port: 4000}:       true,
		{addr: netip.MustParseAddr("10.0.0.2"), port: 4001}: true,
		{addr: netip.MustParseAddr("10.0.0.2"), port: 0}:    true,
	}, other: map[udpEndpoint]bool{{addr: netip.MustParseAddr("0.0.0.0"), port: 27015}: true}}
	got := s.Ports()
	slices.Sort(got)
	if !slices.Equal(got, []uint16{4000, 4001}) {
		t.Fatalf("Ports() = %v", got)
	}
	if got := (udpOwnerSnapshot{none: true}).Ports(); len(got) != 0 {
		t.Fatalf("no Telegram: %v", got)
	}
}
