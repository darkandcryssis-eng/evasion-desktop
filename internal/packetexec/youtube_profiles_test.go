package packetexec

import (
	"context"
	"strings"
	"testing"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/desync"
	"github.com/fitting-1c/evasion/internal/packet"
	"github.com/fitting-1c/evasion/internal/youtubetune"
)

// Профили YouTube с другими пометками ложного ClientHello (подпись MD5, неверная
// сумма, автоматический TTL) должны исполняться на настоящем пакете — и для
// IPv4, и для IPv6: у YouTube есть адреса обоих видов.
func TestYouTubeMarkedFakeProfilesExecute(t *testing.T) {
	fakes := map[string]int{"md5-sld": 2, "md5-multisplit": 6, "badsum-sld": 2, "ttl-multisplit": 6, "ack-disorder": 7, "ack-sld": 7, "ack-multisplit": 8, "ack-fake": 6}
	for name, want := range fakes {
		s, err := youtubetune.Profile(name, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, v6 := range []bool{false, true} {
			pkt := clientHelloPacketV4(t, tlsPayload, baseSeq)
			if v6 {
				pkt = clientHelloPacketV6(t, tlsPayload, baseSeq)
			}
			sink := &capture.SyntheticSink{}
			// Точку разреза «внутри домена» в работе даёт разбор ClientHello.
			in := desync.Input{Direction: core.DirectionOutbound, Payload: tlsPayload, Ordinal: 1, IsClientHello: true,
				Cuts: []core.CutPoint{{Kind: core.CutInsideSLD, Offset: len(tlsPayload) / 2}}}
			conn, err := NewConn(sink, in, capture.Packet{Data: pkt, Dir: core.DirectionOutbound})
			if err != nil {
				t.Fatal(err)
			}
			if err := New().Execute(context.Background(), s, conn); err != nil {
				t.Fatalf("%s v6=%v: %v", name, v6, err)
			}
			if got := len(sink.Sent()); got <= want {
				t.Fatalf("%s v6=%v: sent %d packets, want fakes %d plus the real ClientHello", name, v6, got, want)
			}
			if strings.HasPrefix(name, "ack-") {
				old := 0
				for _, p := range sink.Sent() {
					d, _ := packet.Dissect(p.Data)
					if th, ok := d.TCP(p.Data); ok && th.Ack() == 4294901296 {
						old++
					}
				}
				if old != want {
					t.Fatalf("%s v6=%v: %d packets with the stale ack, want exactly the %d fakes", name, v6, old, want)
				}
			}
		}
	}
}
