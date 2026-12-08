package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/fitting-1c/evasion/internal/windivert"
)

// tcpPacketTo — исходящий IPv4/TCP-сегмент с одним байтом данных.
func tcpPacketTo(t *testing.T, dst string, port uint16) []byte {
	t.Helper()
	b := make([]byte, 41)
	b[0], b[9] = 0x45, 6
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	copy(b[12:], []byte{203, 0, 113, 7})
	a := netip.MustParseAddr(dst).As4()
	copy(b[16:], a[:])
	binary.BigEndian.PutUint16(b[20:], 50000)
	binary.BigEndian.PutUint16(b[22:], port)
	b[32], b[33] = 5<<4, 0x18
	return b
}

func TestInterceptFilterSkipsPureACKs(t *testing.T) {
	if !strings.Contains(interceptFilter, interceptSegments) {
		t.Fatalf("interceptFilter must only lift segments with payload or lifecycle flags: %q", interceptFilter)
	}
	for _, flag := range []string{"tcp.PayloadLength > 0", "tcp.Syn", "tcp.Fin", "tcp.Rst"} {
		if !strings.Contains(interceptSegments, flag) {
			t.Fatalf("interceptSegments lacks %q", flag)
		}
	}
	if !strings.Contains(interceptFilter, " and not impostor") {
		t.Fatalf("interceptFilter must exclude own injections: %q", interceptFilter)
	}
}

func TestInterceptFilterLeavesLocalDestinationsToTheSystem(t *testing.T) {
	for _, filter := range []string{interceptFilter, interceptFilterRedirect} {
		f, err := windivert.ParseFilter(filter)
		if err != nil {
			t.Fatal(err)
		}
		for dst, want := range map[string]bool{
			"127.0.0.1": false, "10.1.2.3": false, "172.16.0.1": false, "172.31.255.254": false,
			"192.168.1.1": false, "169.254.10.10": false,
			"172.32.0.1": true, "11.0.0.1": true, "192.169.0.1": true, "162.159.130.234": true,
		} {
			pkt := tcpPacketTo(t, dst, 443)
			if got := f.Match(pkt, true); got != want {
				t.Errorf("%s: перехват=%v, нужно %v (%s)", dst, got, want, filter[:20])
			}
		}
	}
}

func TestInterceptFilterRedirectKeepsEveryOutboundSegment(t *testing.T) {
	if strings.Contains(interceptFilterRedirect, interceptSegments) {
		t.Fatalf("rtc redirect rewrites every outbound segment; ACKs must stay in the filter: %q", interceptFilterRedirect)
	}
	if !strings.Contains(interceptFilterRedirect, "inbound and tcp and tcp.SrcPort == 8443") {
		t.Fatalf("redirect filter lost inbound restore: %q", interceptFilterRedirect)
	}
}

func TestInboundObserverFilterUsesInterceptSourcePorts(t *testing.T) {
	if !strings.HasPrefix(inboundObserveFilter, "inbound and tcp and ((tcp.Syn and tcp.Ack) or tcp.Rst) and ") {
		t.Fatalf("unexpected inbound observer filter: %q", inboundObserveFilter)
	}
	want := makePortPredicate("tcp.SrcPort", interceptPortList)
	if !strings.HasSuffix(inboundObserveFilter, want) {
		t.Fatalf("observer filter ports = %q, want %q", inboundObserveFilter, want)
	}
	for _, port := range interceptPortList {
		if !strings.Contains(inboundObserveFilter, fmt.Sprintf("tcp.SrcPort == %d", port)) {
			t.Fatalf("observer filter missing source port %d: %q", port, inboundObserveFilter)
		}
	}
}
