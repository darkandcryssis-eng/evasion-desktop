package packetexec

import (
	"context"
	"errors"
	"testing"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/desync"
	"github.com/fitting-1c/evasion/internal/packet"
	"github.com/fitting-1c/evasion/internal/strategy"
)

type coverSink struct {
	got []capture.Packet
	err error
}

func (s *coverSink) Send(p capture.Packet) error {
	if s.err != nil {
		return s.err
	}
	s.got = append(s.got, capture.Packet{Data: append([]byte(nil), p.Data...), Dir: p.Dir, Reinject: p.Reinject})
	return nil
}

func v6Conn(t *testing.T, sink capture.PacketSink) *Conn {
	t.Helper()
	pkt := clientHelloPacketV6(t, tlsPayload, baseSeq)
	c, err := NewConn(sink, desync.Input{Payload: tlsPayload}, capture.Packet{Data: pkt, Dir: core.DirectionOutbound})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestApplyEditEveryHeaderField(t *testing.T) {
	v4 := []strategy.FieldID{
		strategy.FieldIPv4TTL, strategy.FieldIPv4ID, strategy.FieldIPv4Flags,
		strategy.FieldIPv4FragOff, strategy.FieldIPv4TOS, strategy.FieldIPv4Checksum,
	}
	v6 := []strategy.FieldID{strategy.FieldIPv6HopLimit, strategy.FieldIPv6FlowLabel, strategy.FieldIPv6TrafficClass}
	tcp := []strategy.FieldID{
		strategy.FieldTCPSeq, strategy.FieldTCPAck, strategy.FieldTCPFlags,
		strategy.FieldTCPWindow, strategy.FieldTCPUrgent, strategy.FieldTCPChecksum,
	}
	modes := []strategy.TamperMode{strategy.TamperReplace, strategy.TamperAdd, strategy.TamperCorrupt, strategy.TamperMode(99)}
	for _, family := range []struct {
		conn    func(*testing.T, capture.PacketSink) *Conn
		ok, bad []strategy.FieldID
	}{
		{func(t *testing.T, s capture.PacketSink) *Conn { return newConn(t, s, nil) }, append(append([]strategy.FieldID{}, v4...), tcp...), v6},
		{v6Conn, append(append([]strategy.FieldID{}, v6...), tcp...), v4},
	} {
		for _, f := range family.ok {
			for _, m := range modes {
				sink := &coverSink{}
				c := family.conn(t, sink)
				op := desync.Op{Payload: tlsPayload, Frame: desync.FrameSegment, Edits: []strategy.TamperParams{{Field: f, Mode: m, Value: 3}}}
				if err := c.SendFake(context.Background(), op); err != nil || len(sink.got) != 1 {
					t.Fatalf("%s/%d: %v", f, m, err)
				}
			}
		}
		for _, f := range append(family.bad, strategy.FieldTCPWScale, strategy.FieldPayload) {
			c := family.conn(t, &coverSink{})
			op := desync.Op{Payload: tlsPayload, Frame: desync.FrameSegment, Edits: []strategy.TamperParams{{Field: f}}}
			if err := c.SendFake(context.Background(), op); err == nil {
				t.Fatalf("%s: правка недоступного поля принята", f)
			}
		}
	}
	if applyAutoTTL(packet.Dissection{}, nil, strategy.TamperParams{Field: strategy.FieldIPv4TTL}) == nil {
		t.Fatal("автоTTL без сетевого слоя")
	}
	if applyAutoTTL(packet.Dissection{Version: packet.Version4}, nil, strategy.TamperParams{}) == nil ||
		applyAutoTTL(packet.Dissection{Version: packet.Version6}, nil, strategy.TamperParams{}) == nil {
		t.Fatal("автоTTL без заголовка")
	}
}

func TestAssembleRejectsBadTemplate(t *testing.T) {
	pkt := clientHelloPacketV4(t, tlsPayload, baseSeq)
	d, err := packet.Dissect(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := assemble(pkt, packet.Dissection{}, nil, 1); err == nil {
		t.Fatal("PayloadOff=0")
	}
	bad := d
	bad.Version = 0
	if _, _, err := assemble(pkt, bad, nil, 1); err == nil {
		t.Fatal("неизвестная версия")
	}
}

func TestNewConnRejectsBrokenTemplates(t *testing.T) {
	pkt := clientHelloPacketV4(t, tlsPayload, baseSeq)
	if _, err := NewConn(&coverSink{}, desync.Input{}, capture.Packet{Data: []byte{0x45}}); err == nil {
		t.Fatal("мусор")
	}
	if _, err := NewConn(&coverSink{}, desync.Input{}, capture.Packet{Data: pkt[:len(pkt)-5]}); err == nil {
		t.Fatal("усечённый шаблон")
	}
}

type finalAddr struct{ final bool }

func (a finalAddr) WithFinalTCPChecksums() any { return finalAddr{final: true} }

func TestConnSegmentLimitSeqAndErrors(t *testing.T) {
	pkt := clientHelloPacketV4(t, tlsPayload, baseSeq)
	sink := &coverSink{}
	c, err := NewConnAt(sink, desync.Input{Payload: tlsPayload}, capture.Packet{Data: pkt, Reinject: finalAddr{}}, 5000)
	if err != nil {
		t.Fatal(err)
	}
	if c.Input().Payload == nil {
		t.Fatal("Input")
	}
	c.SetSegmentLimit(8)
	if err := c.SendReal(context.Background(), desync.Op{Payload: tlsPayload, Frame: desync.FrameSegment, StreamOffset: 2}); err != nil {
		t.Fatal(err)
	}
	sizes := func() (out []int) {
		for _, p := range sink.got {
			d, _ := packet.Dissect(p.Data)
			out = append(out, len(p.Data)-d.PayloadOff)
		}
		return
	}
	if got := sizes(); len(got) != 3 || got[0] != 8 || got[2] != 4 {
		t.Fatalf("куски %v", got)
	}
	d, _ := packet.Dissect(sink.got[1].Data)
	th, _ := d.TCP(sink.got[1].Data)
	if th.Seq() != 5000+2+8 {
		t.Fatalf("seq %d", th.Seq())
	}
	if a, ok := sink.got[0].Reinject.(finalAddr); !ok || !a.final {
		t.Fatal("адрес реинъекции без итоговых сумм")
	}

	sink.got = nil
	c.SetSegmentTailAligned(true)
	if err := c.SendReal(context.Background(), desync.Op{Payload: tlsPayload, Frame: desync.FrameSegment}); err != nil {
		t.Fatal(err)
	}
	if got := sizes(); len(got) != 3 || got[0] != 4 || got[2] != 8 {
		t.Fatalf("куски с выравниванием хвоста %v", got)
	}

	bad := desync.Op{Payload: tlsPayload, Frame: desync.FrameSegment, Edits: []strategy.TamperParams{{Field: strategy.FieldPayload}}}
	if err := c.SendFake(context.Background(), bad); err == nil {
		t.Fatal("ошибка правки в разрезанной отправке")
	}
	checksumBad := desync.Op{Payload: tlsPayload, Frame: desync.FrameSegment, Edits: []strategy.TamperParams{{Field: strategy.FieldTCPChecksum, Mode: strategy.TamperCorrupt}, {Field: strategy.FieldTCPMSS}}}
	if err := c.SendFake(context.Background(), checksumBad); err == nil {
		t.Fatal("ошибка правки до пересчёта сумм")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if c.SendReal(ctx, desync.Op{Frame: desync.FrameSegment}) == nil || c.SendFake(ctx, desync.Op{Frame: desync.FrameSegment}) == nil {
		t.Fatal("отменённый контекст")
	}
	if !errors.Is(c.SendFake(context.Background(), desync.Op{Frame: desync.Framing(99)}), ErrFrameUnsupported) {
		t.Fatal("неизвестный framing фейка")
	}
	sink.err = errors.New("driver closed")
	if err := c.SendReal(context.Background(), desync.Op{Payload: tlsPayload[:4], Frame: desync.FrameSegment}); !errors.Is(err, sink.err) {
		t.Fatalf("ошибка приёмника: %v", err)
	}
}

func TestConnChecksumEditAfterRecompute(t *testing.T) {
	sink := &coverSink{}
	c := newConn(t, sink, nil)
	op := desync.Op{Payload: tlsPayload, Frame: desync.FrameSegment, Edits: []strategy.TamperParams{
		{Field: strategy.FieldTCPChecksum, Mode: strategy.TamperReplace, Value: 0x1234},
		{Field: strategy.FieldIPv4Checksum, Mode: strategy.TamperReplace, Value: 0x4321},
	}}
	if err := c.SendFake(context.Background(), op); err != nil {
		t.Fatal(err)
	}
	d, th, ih := dissect(t, sink.got[0])
	_ = d
	if th.Checksum() != 0x1234 || ih.Checksum() != 0x4321 {
		t.Fatalf("суммы %x %x", th.Checksum(), ih.Checksum())
	}
	ipBad := desync.Op{Payload: tlsPayload, Frame: desync.FrameSegment, Edits: []strategy.TamperParams{{Field: strategy.FieldIPv4Checksum}}}
	if err := v6Conn(t, sink).SendFake(context.Background(), ipBad); err == nil {
		t.Fatal("сумма IPv4 на IPv6")
	}
}

// optionsPacketV4 — пакет IPv4/TCP с опциями TCP opts (длина кратна 4).
func optionsPacketV4(t *testing.T, opts []byte) []byte {
	t.Helper()
	plain := clientHelloPacketV4(t, tlsPayload, baseSeq)
	buf := make([]byte, 0, len(plain)+len(opts))
	buf = append(buf, plain[:40]...)
	buf = append(buf, opts...)
	buf = append(buf, plain[40:]...)
	buf[2], buf[3] = byte(len(buf)>>8), byte(len(buf))
	buf[32] = byte((20+len(opts))/4) << 4
	d, err := packet.Dissect(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !d.RecomputeChecksums(buf) {
		t.Fatal("суммы")
	}
	return buf
}

func TestApplyEditTCPOptionsAndMissingTCP(t *testing.T) {
	opts := []byte{2, 4, 0x05, 0xb4, 3, 3, 7, 1}
	pkt := optionsPacketV4(t, opts)
	sink := &coverSink{}
	c, err := NewConn(sink, desync.Input{Payload: tlsPayload}, capture.Packet{Data: pkt})
	if err != nil {
		t.Fatal(err)
	}
	op := desync.Op{Payload: tlsPayload, Frame: desync.FrameSegment, Edits: []strategy.TamperParams{
		{Field: strategy.FieldTCPMSS, Mode: strategy.TamperReplace, Value: 536},
		{Field: strategy.FieldTCPWScale, Mode: strategy.TamperReplace, Value: 2},
	}}
	if err := c.SendFake(context.Background(), op); err != nil {
		t.Fatal(err)
	}
	_, th, _ := dissect(t, sink.got[0])
	if mss, _ := th.MSS(); mss != 536 {
		t.Fatalf("MSS %d", mss)
	}
	if ws, _ := th.WindowScale(); ws != 2 {
		t.Fatalf("WScale %d", ws)
	}
	for _, f := range []strategy.FieldID{
		strategy.FieldTCPSeq, strategy.FieldTCPAck, strategy.FieldTCPFlags, strategy.FieldTCPWindow,
		strategy.FieldTCPUrgent, strategy.FieldTCPChecksum, strategy.FieldTCPMSS, strategy.FieldTCPWScale,
	} {
		if applyEdit(packet.Dissection{}, nil, strategy.TamperParams{Field: f}) == nil {
			t.Fatalf("%s без TCP", f)
		}
	}
}

func TestEmitSegmentReportsBuildErrors(t *testing.T) {
	full := make([]byte, 40)
	for i := range full {
		full[i] = 1 // NOP: места под MD5 нет
	}
	c, err := NewConn(&coverSink{}, desync.Input{}, capture.Packet{Data: optionsPacketV4(t, full)})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SendFake(context.Background(), desync.Op{Payload: tlsPayload, Frame: desync.FrameSegment, InsertMD5Sig: true}); err == nil {
		t.Fatal("MD5 без места под опцию")
	}
	c.d.PayloadOff = 0
	if err := c.SendReal(context.Background(), desync.Op{Payload: tlsPayload, Frame: desync.FrameSegment}); err == nil {
		t.Fatal("битый разбор шаблона")
	}
	if _, err := NewConnAt(&coverSink{}, desync.Input{}, capture.Packet{Data: []byte{1}}, 1); err == nil {
		t.Fatal("NewConnAt с мусором")
	}
}
