package main

import (
	"encoding/binary"
	"strings"
	"testing"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/iplist"
	"github.com/fitting-1c/evasion/internal/packet"
	"github.com/fitting-1c/evasion/internal/windivert"
)

type recordSink struct{ sent []capture.Packet }

func (s *recordSink) Send(p capture.Packet) error {
	s.sent = append(s.sent, capture.Packet{Data: append([]byte(nil), p.Data...), Dir: p.Dir, Reinject: p.Reinject})
	return nil
}

// udpTo — исходящий UDP-пакет игры к адресу dst:port.
func udpTo(dst [4]byte, port uint16) []byte {
	b := make([]byte, 20+8+64)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	b[8] = 64
	b[9] = 17
	copy(b[12:16], []byte{192, 168, 1, 10})
	copy(b[16:20], dst[:])
	binary.BigEndian.PutUint16(b[20:22], 50123)
	binary.BigEndian.PutUint16(b[22:24], port)
	binary.BigEndian.PutUint16(b[24:26], uint16(len(b)-20))
	for i := 28; i < len(b); i++ {
		b[i] = byte(i)
	}
	if d, err := packet.Dissect(b); err == nil {
		d.RecomputeChecksums(b)
	}
	return b
}

func TestIPListDesyncFilter(t *testing.T) {
	set, err := iplist.Parse("50.19.208.10/32\n3.233.193.180/32")
	if err != nil {
		t.Fatal(err)
	}
	f := ipListDesyncFilter(set)
	for _, want := range []string{"outbound", "not impostor", "ip.DstAddr == 50.19.208.10", "ip.DstAddr == 3.233.193.180", "udp.DstPort != 53", "tcp.DstPort != 443", "tcp.DstPort != 8443"} {
		if !strings.Contains(f, want) {
			t.Fatalf("filter %q lacks %q", f, want)
		}
	}
	if ipListDesyncFilter(&iplist.Set{}) != "" {
		t.Fatal("empty list must not open a filter")
	}
}

// Игра на UDP к адресу из списка получает ложные пакеты;
// чужой адрес — нет.
func TestIPListDesyncGameUDP(t *testing.T) {
	set, err := iplist.Parse("50.19.208.10/32")
	if err != nil {
		t.Fatal(err)
	}
	proc := newIPListProcessor()
	sink := &recordSink{}
	pkt := capture.Packet{Data: udpTo([4]byte{50, 19, 208, 10}, 7777), Dir: core.DirectionOutbound, Reinject: windivert.Address{}}
	if !listedDestination(set, pkt.Data) {
		t.Fatal("адрес из списка не распознан")
	}
	proc.Before(pkt, sink)
	if len(sink.sent) == 0 {
		t.Fatal("к игре по UDP не ушло ни одного ложного пакета")
	}
	for _, s := range sink.sent {
		if string(s.Data) == string(pkt.Data) {
			t.Fatal("ложный пакет совпадает с настоящим")
		}
	}
	if listedDestination(set, udpTo([4]byte{198, 51, 100, 1}, 7777)) {
		t.Fatal("чужой адрес принят за адрес из списка")
	}
}
