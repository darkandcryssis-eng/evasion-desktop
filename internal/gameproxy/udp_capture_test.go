package gameproxy

import (
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/windivert"
)

func TestUDPPortFilter(t *testing.T) {
	const base = "outbound and udp or outbound and tcp"
	ports := []uint16{50003, 0, 50001, 50003}
	if got := udpPortFilter(base, ports); got != "("+base+") and udp and (udp.SrcPort == 50001 or udp.SrcPort == 50003)" {
		t.Fatalf("filter = %q", got)
	}
	if !slices.Equal(ports, []uint16{50003, 0, 50001, 50003}) || udpPortFilter(base, []uint16{0}) != "" {
		t.Fatal("mutated input or captured with no valid port")
	}
	many := make([]uint16, udpCapturePortLimit+1)
	for i := range many {
		many[i] = uint16(i + 10000)
	}
	got := udpPortFilter(base, many)
	if strings.Count(got, "udp.SrcPort") != udpCapturePortLimit || got != udpPortFilter(base, many[:udpCapturePortLimit]) {
		t.Fatalf("port cap not applied: %s", got)
	}
	if _, err := windivert.ParseFilter(got); err != nil {
		t.Fatal(err)
	}
}

type fakeUDPPortHandle struct {
	queue    chan capture.Packet
	sent     []byte
	closed   bool
	shutdown sync.Once
}

func (h *fakeUDPPortHandle) Recv() (capture.Packet, error) {
	if p, ok := <-h.queue; ok {
		return p, nil
	}
	return capture.Packet{}, io.EOF
}

func (h *fakeUDPPortHandle) Send(p capture.Packet) error {
	h.sent = append(h.sent, p.Data[0])
	return nil
}

func (h *fakeUDPPortHandle) ShutdownReceive() error {
	h.shutdown.Do(func() { close(h.queue) })
	return nil
}

func (h *fakeUDPPortHandle) Close() error {
	h.closed = true
	return h.ShutdownReceive()
}

func TestUDPPortCaptureSwapsAndDrains(t *testing.T) {
	var ports []uint16
	var handles []*fakeUDPPortHandle
	c, err := newUDPPortCapture("outbound", func() []uint16 { return ports }, func(string) (bridgeCapture, error) {
		h := &fakeUDPPortHandle{queue: make(chan capture.Packet, 1)}
		handles = append(handles, h)
		return h, nil
	}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if len(handles) != 0 {
		t.Fatal("opened a handle without ports")
	}
	refresh := func(selected ...uint16) {
		t.Helper()
		ports = selected
		if err := c.refresh(); err != nil {
			t.Fatal(err)
		}
	}
	packet := func(n byte) capture.Packet { return capture.Packet{Data: []byte{n}} }
	next := func(want byte) capture.Packet {
		t.Helper()
		p, err := c.Recv()
		if err != nil || !slices.Equal(p.Data, []byte{want}) {
			t.Fatalf("Recv() = %v, %v; want %v", p.Data, err, want)
		}
		return p
	}
	refresh(50001)
	handles[0].queue <- packet(1)
	refresh(50002)
	handles[1].queue <- packet(2)
	if err := c.sendOriginal(next(1)); err != nil {
		t.Fatal(err)
	}
	if err := c.Send(packet(3)); err != nil {
		t.Fatal(err)
	}
	refresh()
	if err := c.sendOriginal(next(2)); err != nil {
		t.Fatal(err)
	}
	if err := c.Send(packet(4)); err != nil {
		t.Fatal(err)
	}
	refresh(50003)
	handles[2].queue <- packet(5)
	next(5)
	if !handles[0].closed || !handles[1].closed || !slices.Equal(handles[0].sent, []byte{1}) || !slices.Equal(handles[1].sent, []byte{3, 2}) {
		t.Fatalf("old handles not drained through their own send path: %v / %v", handles[0].sent, handles[1].sent)
	}
	if err := c.ShutdownReceive(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Recv(); !errors.Is(err, io.EOF) {
		t.Fatalf("Recv after shutdown: %v", err)
	}
}

func TestUDPPortCaptureKeepsHandleOnOpenError(t *testing.T) {
	ports := []uint16{50001}
	openErr := errors.New("driver refused filter")
	old := &fakeUDPPortHandle{queue: make(chan capture.Packet, 1)}
	c, err := newUDPPortCapture("outbound", func() []uint16 { return ports }, func(string) (bridgeCapture, error) {
		if ports[0] == 50001 {
			return old, nil
		}
		return nil, openErr
	}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ports = []uint16{50002}
	if err := c.refresh(); !errors.Is(err, openErr) {
		t.Fatalf("refresh error = %v", err)
	}
	old.queue <- capture.Packet{Data: []byte{1}}
	if p, err := c.Recv(); err != nil || !slices.Equal(p.Data, []byte{1}) || old.closed {
		t.Fatalf("old handle stopped receiving: %v, %v", p.Data, err)
	}
}
