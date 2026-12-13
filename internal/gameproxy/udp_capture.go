package gameproxy

import (
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
)

const udpCapturePortLimit = 64

func udpPortFilter(base string, ports []uint16) string {
	ports = slices.Clone(ports)
	slices.Sort(ports)
	ports = slices.Compact(ports)
	if len(ports) > 0 && ports[0] == 0 {
		ports = ports[1:]
	}
	if len(ports) == 0 {
		return ""
	}
	ports = ports[:min(len(ports), udpCapturePortLimit)]
	parts := make([]string, 0, len(ports))
	for _, port := range ports {
		parts = append(parts, "udp.SrcPort == "+strconv.Itoa(int(port)))
	}
	return "(" + base + ") and udp and (" + strings.Join(parts, " or ") + ")"
}

type bridgeCapture interface {
	Recv() (capture.Packet, error)
	Send(capture.Packet) error
	ShutdownReceive() error
	Close() error
}

type udpCaptureHandle struct {
	bridgeCapture
	closed bool
}

func (h *udpCaptureHandle) close() error {
	if h.closed {
		return nil
	}
	h.closed = true
	return h.Close()
}

type udpPortCapture struct {
	base  string
	ports func() []uint16
	open  func(string) (bridgeCapture, error)
	stop  chan struct{}
	done  chan struct{}
	mu    sync.Mutex
	ready *sync.Cond

	filter  string
	current *udpCaptureHandle
	queue   []*udpCaptureHandle
	stopped bool
}

func newUDPPortCapture(base string, ports func() []uint16, open func(string) (bridgeCapture, error), every time.Duration) (*udpPortCapture, error) {
	c := &udpPortCapture{base: base, ports: ports, open: open, stop: make(chan struct{}), done: make(chan struct{})}
	c.ready = sync.NewCond(&c.mu)
	if err := c.refresh(); err != nil {
		return nil, err
	}
	go func() {
		defer close(c.done)
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			select {
			case <-c.stop:
				return
			case <-ticker.C:
				_ = c.refresh()
			}
		}
	}()
	return c, nil
}

func (c *udpPortCapture) refresh() error {
	filter := udpPortFilter(c.base, c.ports())
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped || filter == c.filter {
		return nil
	}
	var next *udpCaptureHandle
	if filter != "" {
		h, err := c.open(filter)
		if err != nil {
			return err
		}
		next = &udpCaptureHandle{bridgeCapture: h}
		c.queue = append(c.queue, next)
	}
	old := c.current
	c.current, c.filter = next, filter
	c.ready.Signal()
	if old != nil && old.ShutdownReceive() != nil {
		_ = old.close()
	}
	return nil
}

func (c *udpPortCapture) Recv() (capture.Packet, error) {
	for {
		c.mu.Lock()
		for len(c.queue) == 0 && !c.stopped {
			c.ready.Wait()
		}
		if len(c.queue) == 0 {
			c.mu.Unlock()
			return capture.Packet{}, io.EOF
		}
		h := c.queue[0]
		c.mu.Unlock()

		p, err := h.Recv()
		if err == nil {
			return p, nil
		}
		c.mu.Lock()
		c.queue[0] = nil
		c.queue = c.queue[1:]
		failed := h == c.current && !c.stopped
		_ = h.close()
		if failed {
			c.current = nil
			c.stopLocked()
		}
		c.mu.Unlock()
		if failed {
			return capture.Packet{}, err
		}
	}
}

func (c *udpPortCapture) sendOriginal(p capture.Packet) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.queue) == 0 || c.queue[0].closed {
		return nil
	}
	return c.queue[0].Send(p)
}

func (c *udpPortCapture) Send(p capture.Packet) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current == nil || c.current.closed {
		return nil
	}
	return c.current.Send(p)
}

func (c *udpPortCapture) stopLocked() {
	if !c.stopped {
		c.stopped = true
		close(c.stop)
		c.ready.Broadcast()
	}
}

func (c *udpPortCapture) ShutdownReceive() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped {
		return nil
	}
	c.stopLocked()
	if c.current != nil {
		return c.current.ShutdownReceive()
	}
	return nil
}

func (c *udpPortCapture) Close() error {
	c.mu.Lock()
	c.stopLocked()
	var first error
	for _, h := range c.queue {
		if err := h.close(); err != nil && first == nil {
			first = err
		}
	}
	c.current = nil
	c.mu.Unlock()
	<-c.done
	return first
}
