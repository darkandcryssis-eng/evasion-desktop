package intercept

import (
	"context"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/flow"
	"github.com/fitting-1c/evasion/internal/packetexec"
)

type benchmarkSink struct{}

func (benchmarkSink) Send(capture.Packet) error { return nil }

func benchmarkTCPPacket() capture.Packet {
	data := make([]byte, 40+1200)
	data[0], data[8], data[9], data[32], data[33] = 0x45, 64, 6, 0x50, 0x18
	binary.BigEndian.PutUint16(data[2:4], uint16(len(data)))
	copy(data[12:16], []byte{10, 0, 0, 1})
	copy(data[16:20], []byte{93, 184, 216, 34})
	binary.BigEndian.PutUint16(data[20:22], 50000)
	binary.BigEndian.PutUint16(data[22:24], 443)
	return capture.Packet{Data: data, Dir: core.DirectionOutbound}
}

func newBenchmarkEngine(b *testing.B, source capture.PacketSource) *Engine {
	b.Helper()
	e, err := New(Options{Source: source, Sink: benchmarkSink{}, Flows: flow.NewTable(4096, time.Minute, testDetector), Provider: fakeProvider{}, Exec: packetexec.New(), Parse: fixedParser("example.com")})
	if err != nil {
		b.Fatal(err)
	}
	return e
}

func BenchmarkEstablishedTCPForward(b *testing.B) {
	e := newBenchmarkEngine(b, capture.NewSyntheticSource())
	pkt := benchmarkTCPPacket()
	ctx := context.Background()
	e.handle(ctx, pkt)
	b.SetBytes(1200)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.handle(ctx, pkt)
	}
}

type repeatingBenchmarkSource struct {
	pkt       capture.Packet
	remaining int
}

func (s *repeatingBenchmarkSource) Recv() (capture.Packet, error) {
	if s.remaining == 0 {
		return capture.Packet{}, io.EOF
	}
	s.remaining--
	return s.pkt, nil
}

func BenchmarkEstablishedTCPForwardRun(b *testing.B) {
	source := &repeatingBenchmarkSource{pkt: benchmarkTCPPacket(), remaining: b.N}
	e := newBenchmarkEngine(b, source)
	ctx := context.Background()
	e.handle(ctx, source.pkt)
	b.SetBytes(1200)
	b.ReportAllocs()
	b.ResetTimer()
	if err := e.Run(ctx); err != nil {
		b.Fatal(err)
	}
}
