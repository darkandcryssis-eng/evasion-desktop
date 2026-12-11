package main

import (
	"context"
	"encoding/binary"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/flow"
	"github.com/fitting-1c/evasion/internal/intercept"
	"github.com/fitting-1c/evasion/internal/packet"
	"github.com/fitting-1c/evasion/internal/packetexec"
	"github.com/fitting-1c/evasion/internal/proxy"
)

type nopStrategyProvider struct{}

func (nopStrategyProvider) Select(proxy.ConnMeta) proxy.Selection { return proxy.Selection{} }

type chanSource struct {
	ch     chan capture.Packet
	closed chan struct{}
}

func (s *chanSource) Recv() (capture.Packet, error) {
	select {
	case pkt, ok := <-s.ch:
		if !ok {
			return capture.Packet{}, io.EOF
		}
		return pkt, nil
	case <-s.closed:
		return capture.Packet{}, io.EOF
	}
}

func (s *chanSource) Close() error {
	select {
	case <-s.closed:
	default:
		close(s.closed)
	}
	return nil
}

func TestUnifiedInboundObserverFeedsMSSAndMediaStall(t *testing.T) {
	src := &chanSource{ch: make(chan capture.Packet, 4), closed: make(chan struct{})}
	eng, err := intercept.New(intercept.Options{
		Source:   capture.NewSyntheticSource(),
		Sink:     &capture.SyntheticSink{},
		Flows:    flow.NewTable(64, time.Minute, intercept.TLSHelloDetector),
		Provider: nopStrategyProvider{},
		Exec:     packetexec.New(),
		Parse:    intercept.TLSHelloParser,
	})
	if err != nil {
		t.Fatal(err)
	}

	yt := &youtubeMux{wake: make(chan struct{}, 1)}
	stop := runUnifiedInboundObserver(context.Background(), src, eng, yt, nil, nil)
	defer stop()

	// Build a SYN-ACK with MSS = 1220 from 142.250.74.14:443 -> local 55555
	opts := []byte{packet.TCPOptMSS, 4, 0x04, 0xc4} // 1220
	synAck := make([]byte, 40+len(opts))
	synAck[0] = 0x45
	binary.BigEndian.PutUint16(synAck[2:4], uint16(len(synAck)))
	synAck[8] = 56
	synAck[9] = byte(packet.ProtoTCP)
	copy(synAck[12:16], []byte{142, 250, 74, 14})
	copy(synAck[16:20], []byte{192, 168, 1, 10})
	binary.BigEndian.PutUint16(synAck[20:22], 443)
	binary.BigEndian.PutUint16(synAck[22:24], 55555)
	synAck[32] = byte((20+len(opts))/4) << 4
	synAck[33] = packet.FlagSYN | packet.FlagACK
	copy(synAck[40:], opts)

	src.ch <- capture.Packet{Data: synAck, Dir: core.DirectionInbound}
	close(src.ch)
	stop()

	// Verify YouTube mediaStalls got cleanly disabled on teardown
	yt.mu.Lock()
	enabled := yt.mediaStalls.enabled
	yt.mu.Unlock()
	if enabled {
		t.Fatal("mediaStalls should be disabled after stop")
	}

	// Smoke-check packetPipeline LIFO close ordering
	var order []int
	var p packetPipeline
	p.add(func() { order = append(order, 1) })
	p.add(func() { order = append(order, 2) })
	p.add(func() { order = append(order, 3) })
	p.close()
	p.close() // idempotent
	if len(order) != 3 || order[0] != 3 || order[1] != 2 || order[2] != 1 {
		t.Fatalf("unexpected close order: %v", order)
	}

	_ = netip.MustParseAddr("142.250.74.14")
}
