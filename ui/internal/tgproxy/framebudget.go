package tgproxy

import (
	"context"
	"io"
	"sync"
	"time"
)

const clientFrameBudget = 128 << 20

type frameBudget struct {
	mu       sync.Mutex
	used     int
	released chan struct{}
}

func (b *frameBudget) acquire(ctx context.Context, size int) error {
	for {
		b.mu.Lock()
		if b.used+size <= clientFrameBudget {
			b.used += size
			b.mu.Unlock()
			return nil
		}
		if b.released == nil {
			b.released = make(chan struct{})
		}
		released := b.released
		b.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-released:
		}
	}
}

func (b *frameBudget) release(size int) {
	b.mu.Lock()
	b.used -= size
	if b.released != nil {
		close(b.released)
		b.released = nil
	}
	b.mu.Unlock()
}

func (s *Server) readClientFrame(ctx context.Context, r io.Reader, protocol byte, copies int, setDeadline func(time.Time) error) clientFrameMsg {
	hdr, size, err := readPacketHeader(r, protocol)
	noop := func() {}
	if err != nil {
		return clientFrameMsg{err: err, release: noop}
	}
	length := len(hdr) + int(size)
	release := noop
	if length >= bufferedDownFrameMax {
		reserved := copies * length
		if err := s.frameBudget.acquire(ctx, reserved); err != nil {
			return clientFrameMsg{err: err, release: noop}
		}
		release = func() { s.frameBudget.release(reserved) }
		if setDeadline != nil {
			if err := setDeadline(time.Now().Add(10 * time.Second)); err != nil {
				release()
				return clientFrameMsg{err: err, release: noop}
			}
			defer setDeadline(time.Time{})
		}
	}
	frame := make([]byte, length)
	copy(frame, hdr)
	if _, err := io.ReadFull(r, frame[len(hdr):]); err != nil {
		release()
		return clientFrameMsg{err: err, release: noop}
	}
	return clientFrameMsg{frame: frame, release: release}
}
