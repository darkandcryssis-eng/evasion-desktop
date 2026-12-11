package packetexec

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/desync"
	"github.com/fitting-1c/evasion/internal/packet"
	"github.com/fitting-1c/evasion/internal/strategy"
)

func TestExecuteIPv4FragmentationForwardAndReverse(t *testing.T) {
	payload := bytes.Repeat([]byte("ABCDEFGH"), 16) // 128 bytes
	for _, order := range []string{"forward", "reverse"} {
		t.Run(order, func(t *testing.T) {
			raw := `{"rules":[{"direction":"outbound","trigger":{"match":"client_hello"},"action":{"kind":"fragment","params":{"proto":"ip","offset":40,"order":"` + order + `"},"left":{"kind":"send"},"right":{"kind":"send"}}}]}`
			s, err := strategy.Unmarshal([]byte(raw), strategy.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			sink := &capture.SyntheticSink{}
			tmpl := clientHelloPacketV4(t, payload, baseSeq)
			conn, err := NewConn(sink, desync.Input{
				Direction:     core.DirectionOutbound,
				Payload:       payload,
				Ordinal:       1,
				IsClientHello: true,
			}, capture.Packet{Data: tmpl, Dir: core.DirectionOutbound})
			if err != nil {
				t.Fatal(err)
			}
			if err := New().Execute(context.Background(), s, conn); err != nil {
				t.Fatalf("Execute: %v", err)
			}
			sent := sink.Sent()
			if len(sent) != 2 {
				t.Fatalf("sent=%d want 2 fragments", len(sent))
			}

			// Verify IPv4 headers, DF=0, MF flags, 8-byte alignment, and exact reassembly with valid TCP checksum!
			var ipID uint16
			reassembledL4 := make(map[int][]byte)
			totalL4Len := 0
			offsets := make([]uint16, 0, len(sent))
			for idx, pkt := range sent {
				d, err := packet.Dissect(pkt.Data)
				if err != nil {
					t.Fatalf("frag[%d] dissect: %v", idx, err)
				}
				ih, ok := d.IPv4(pkt.Data)
				if !ok {
					t.Fatalf("frag[%d] not IPv4", idx)
				}
				if idx == 0 {
					ipID = ih.ID()
					if ipID == 0 {
						t.Fatal("IPv4 fragment ID must be non-zero")
					}
				} else if ih.ID() != ipID {
					t.Fatalf("frag[%d] ID=%d want %d", idx, ih.ID(), ipID)
				}
				if ih.Flags()&0x02 != 0 {
					t.Fatalf("frag[%d] DF bit must be cleared", idx)
				}
				// Verify IPv4 header checksum
				origSum := ih.Checksum()
				ih.RecomputeChecksum()
				if ih.Checksum() != origSum {
					t.Fatalf("frag[%d] bad IPv4 header checksum", idx)
				}
				fragOffBytes := int(ih.FragOffset()) * 8
				fragBody := pkt.Data[ih.HeaderLen():]
				isLast := ih.Flags()&0x01 == 0
				if !isLast && len(fragBody)%8 != 0 {
					t.Fatalf("frag[%d] non-last len %d not multiple of 8", idx, len(fragBody))
				}
				offsets = append(offsets, ih.FragOffset())
				reassembledL4[fragOffBytes] = append([]byte(nil), fragBody...)
				if end := fragOffBytes + len(fragBody); end > totalL4Len {
					totalL4Len = end
				}
			}

			if order == "reverse" && offsets[0] <= offsets[1] {
				t.Fatalf("reverse order expected higher offset first, got %v", offsets)
			}
			if order == "forward" && offsets[0] >= offsets[1] {
				t.Fatalf("forward order expected lower offset first, got %v", offsets)
			}

			// Reassemble complete IPv4 + L4 datagram and verify TCP checksum & payload
			l4 := make([]byte, totalL4Len)
			for off, b := range reassembledL4 {
				copy(l4[off:], b)
			}
			full := append(append([]byte(nil), sent[0].Data[:20]...), l4...)
			ih := packet.IPv4Header(full[:20])
			ih.SetTotalLen(uint16(len(full)))
			ih.SetFragOffset(0)
			ih.SetFlags(0)
			ih.RecomputeChecksum()
			d, err := packet.Dissect(full)
			if err != nil {
				t.Fatalf("reassembled dissect: %v", err)
			}
			th, ok := d.TCP(full)
			if !ok {
				t.Fatal("reassembled missing TCP")
			}
			gotSum := th.Checksum()
			if !d.RecomputeChecksums(full) {
				t.Fatal("recompute")
			}
			if th.Checksum() != gotSum {
				t.Fatalf("reassembled TCP checksum mismatch: got %#x want %#x", gotSum, th.Checksum())
			}
			if !bytes.Equal(full[d.PayloadOff:], payload) {
				t.Fatal("reassembled payload mismatch")
			}
		})
	}
}

func TestExecuteIPv6Fragmentation(t *testing.T) {
	payload := bytes.Repeat([]byte("01234567"), 16) // 128 bytes
	raw := `{"rules":[{"direction":"outbound","trigger":{"match":"client_hello"},"action":{"kind":"multisplit","params":{"proto":"ip","offsets":[32,80],"order":"reverse"}}}]}`
	s, err := strategy.Unmarshal([]byte(raw), strategy.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	sink := &capture.SyntheticSink{}
	tmpl := clientHelloPacketV6(t, payload, baseSeq)
	conn, err := NewConn(sink, desync.Input{
		Direction:     core.DirectionOutbound,
		Payload:       payload,
		Ordinal:       1,
		IsClientHello: true,
	}, capture.Packet{Data: tmpl, Dir: core.DirectionOutbound})
	if err != nil {
		t.Fatal(err)
	}
	if err := New().Execute(context.Background(), s, conn); err != nil {
		t.Fatalf("Execute IPv6 frag: %v", err)
	}
	sent := sink.Sent()
	if len(sent) != 3 {
		t.Fatalf("sent=%d want 3 IPv6 fragments", len(sent))
	}

	var fragID uint32
	l4Parts := make(map[int][]byte)
	totalL4 := 0
	for i, pkt := range sent {
		d, err := packet.Dissect(pkt.Data)
		if err != nil {
			t.Fatalf("v6 frag[%d] dissect: %v", i, err)
		}
		if d.Version != packet.Version6 {
			t.Fatalf("v6 frag[%d] version=%v", i, d.Version)
		}
		if packet.Protocol(pkt.Data[6]) != packet.ProtoFragment {
			t.Fatalf("v6 frag[%d] nextHdr=%d want 44", i, pkt.Data[6])
		}
		fh := pkt.Data[40:48]
		if packet.Protocol(fh[0]) != packet.ProtoTCP {
			t.Fatalf("v6 frag[%d] frag.nextHdr=%d want TCP", i, fh[0])
		}
		offAndM := binary.BigEndian.Uint16(fh[2:4])
		fragOff := int(offAndM>>3) * 8
		mFlag := offAndM & 1
		id := binary.BigEndian.Uint32(fh[4:8])
		if i == 0 {
			fragID = id
		} else if id != fragID {
			t.Fatalf("v6 frag[%d] id mismatch", i)
		}
		body := pkt.Data[48:]
		if mFlag == 1 && len(body)%8 != 0 {
			t.Fatalf("v6 frag[%d] non-last len %d not multiple of 8", i, len(body))
		}
		l4Parts[fragOff] = append([]byte(nil), body...)
		if end := fragOff + len(body); end > totalL4 {
			totalL4 = end
		}
	}

	l4 := make([]byte, totalL4)
	for off, b := range l4Parts {
		copy(l4[off:], b)
	}
	full := make([]byte, 40+len(l4))
	copy(full[:40], sent[0].Data[:40])
	full[6] = byte(packet.ProtoTCP)
	packet.IPv6Header(full[:40]).SetPayloadLen(uint16(len(l4)))
	copy(full[40:], l4)
	d, err := packet.Dissect(full)
	if err != nil {
		t.Fatalf("reassembled v6 dissect: %v", err)
	}
	th, _ := d.TCP(full)
	gotSum := th.Checksum()
	if !d.RecomputeChecksums(full) {
		t.Fatal("v6 recompute")
	}
	if th.Checksum() != gotSum {
		t.Fatalf("reassembled IPv6 TCP checksum mismatch: %#x vs %#x", gotSum, th.Checksum())
	}
	if !bytes.Equal(full[d.PayloadOff:], payload) {
		t.Fatal("reassembled IPv6 payload mismatch")
	}
}

func TestApplyEditTCPTimestampBadAckDataNoAck(t *testing.T) {
	tsOpts := []byte{
		packet.TCPOptNop, packet.TCPOptNop,
		packet.TCPOptTimestamp, 10,
		0x00, 0x10, 0x00, 0x00, // TSval = 0x100000
		0x00, 0x20, 0x00, 0x00, // TSecr = 0x200000
	}
	pkt := optionsPacketV4(t, tsOpts)
	sink := &coverSink{}
	c, err := NewConn(sink, desync.Input{Payload: tlsPayload}, capture.Packet{Data: pkt, Dir: core.DirectionOutbound})
	if err != nil {
		t.Fatal(err)
	}
	op := desync.Op{
		Payload: tlsPayload,
		Frame:   desync.FrameSegment,
		Edits: []strategy.TamperParams{
			{Field: strategy.FieldTCPTSVal, Mode: strategy.TamperAdd, Value: uint64(uint32(0xfff0bdc0))}, // -1000000
			{Field: strategy.FieldTCPAck, Mode: strategy.TamperAdd, Value: uint64(uint32(0xfffeff30))},   // -66000
			{Field: strategy.FieldTCPFlags, Mode: strategy.TamperReplace, Value: uint64(packet.FlagPSH)}, // datanoack
		},
	}
	if err := c.SendFake(context.Background(), op); err != nil {
		t.Fatalf("SendFake: %v", err)
	}
	_, th, _ := dissect(t, sink.got[0])
	tsVal, tsEcr, err := th.Timestamp()
	if err != nil {
		t.Fatalf("Timestamp: %v", err)
	}
	baseTS := uint32(0x100000)
	deltaTS := uint32(0xfff0bdc0)
	wantTS := baseTS + deltaTS
	if tsVal != wantTS || tsEcr != 0x200000 {
		t.Fatalf("ts=(%#x,%#x) want (%#x,0x200000)", tsVal, tsEcr, wantTS)
	}
	if th.Flags() != packet.FlagPSH {
		t.Fatalf("flags=%#x want PSH without ACK", th.Flags())
	}
}
