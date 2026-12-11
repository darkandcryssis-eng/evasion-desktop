package inbound

import (
	"context"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/packet"
)

func buildSynAckV4(t *testing.T, win uint16, wscale uint8, flags uint8) []byte {
	t.Helper()
	opts := []byte{
		packet.TCPOptMSS, 4, 0x05, 0xb4,
		packet.TCPOptWindowScl, 3, wscale,
		packet.TCPOptNop,
	}
	total := 20 + 20 + len(opts)
	buf := make([]byte, total)
	buf[0] = 0x45
	binary.BigEndian.PutUint16(buf[2:4], uint16(total))
	buf[8] = 56
	buf[9] = byte(packet.ProtoTCP)
	copy(buf[12:16], []byte{142, 250, 74, 14})
	copy(buf[16:20], []byte{192, 168, 1, 10})
	binary.BigEndian.PutUint16(buf[20:22], 443)
	binary.BigEndian.PutUint16(buf[22:24], 54321)
	buf[32] = byte((20+len(opts))/4) << 4
	buf[33] = flags
	binary.BigEndian.PutUint16(buf[34:36], win)
	copy(buf[40:], opts)

	d, err := packet.Dissect(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !d.RecomputeChecksums(buf) {
		t.Fatal("recompute checksums")
	}
	return buf
}

func TestApplySynAckWSizeClampsWindowAndScale(t *testing.T) {
	pkt := buildSynAckV4(t, 65535, 7, packet.FlagSYN|packet.FlagACK)
	changed, err := ApplySynAckWSize(pkt, WSizeConfig{Window: 120, ScaleFactor: 0})
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	d, err := packet.Dissect(pkt)
	if err != nil {
		t.Fatal(err)
	}
	th, ok := d.TCP(pkt)
	if !ok {
		t.Fatal("missing TCP")
	}
	if th.Window() != 120 {
		t.Fatalf("window=%d want 120", th.Window())
	}
	ws, err := th.WindowScale()
	if err != nil || ws != 0 {
		t.Fatalf("wscale=%d err=%v want 0", ws, err)
	}
	origSum := th.Checksum()
	if !d.RecomputeChecksums(pkt) {
		t.Fatal("recompute")
	}
	if th.Checksum() != origSum {
		t.Fatalf("checksum mismatch: got 0x%04x want 0x%04x", origSum, th.Checksum())
	}
}

func TestApplySynAckWSizeSkipsNonSynAckAndUnmatched(t *testing.T) {
	ackOnly := buildSynAckV4(t, 65535, 7, packet.FlagACK)
	if changed, err := ApplySynAckWSize(ackOnly, WSizeConfig{Window: 64, ScaleFactor: 0}); err != nil || changed {
		t.Fatalf("non-SYN-ACK modified: changed=%v err=%v", changed, err)
	}

	synAck := buildSynAckV4(t, 65535, 7, packet.FlagSYN|packet.FlagACK)
	if changed, err := ApplySynAckWSize(synAck, WSizeConfig{
		Window:      64,
		ScaleFactor: -1,
		Match:       func(remote netip.Addr) bool { return false },
	}); err != nil || changed {
		t.Fatalf("unmatched SYN-ACK modified: changed=%v err=%v", changed, err)
	}
}

func TestRunWSizeForwardsAndClamps(t *testing.T) {
	pkt := buildSynAckV4(t, 32768, 6, packet.FlagSYN|packet.FlagACK)
	src := capture.NewSyntheticSource(capture.Packet{Data: pkt, Dir: core.DirectionInbound})
	sink := &capture.SyntheticSink{}

	if err := RunWSize(context.Background(), src, sink, WSizeConfig{Window: 80, ScaleFactor: 1}); err != nil {
		t.Fatal(err)
	}
	sent := sink.Sent()
	if len(sent) != 1 {
		t.Fatalf("sent=%d want 1", len(sent))
	}
	d, _ := packet.Dissect(sent[0].Data)
	th, _ := d.TCP(sent[0].Data)
	if th.Window() != 80 {
		t.Fatalf("window=%d want 80", th.Window())
	}
	if ws, _ := th.WindowScale(); ws != 1 {
		t.Fatalf("wscale=%d want 1", ws)
	}
}
