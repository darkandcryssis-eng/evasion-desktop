package albion

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func udpPacket(src, dst netip.AddrPort, payload []byte) []byte {
	b := make([]byte, 28+len(payload))
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	b[8], b[9] = 64, 17
	s, d := src.Addr().As4(), dst.Addr().As4()
	copy(b[12:], s[:])
	copy(b[16:], d[:])
	binary.BigEndian.PutUint16(b[20:], src.Port())
	binary.BigEndian.PutUint16(b[22:], dst.Port())
	binary.BigEndian.PutUint16(b[24:], uint16(8+len(payload)))
	copy(b[28:], payload)
	return b
}

func TestWatcherCountsOnlyClientFlows(t *testing.T) {
	local := netip.MustParseAddr("192.168.1.10")
	europe := netip.MustParseAddrPort("193.169.238.210:5055")
	asia := netip.MustParseAddrPort("5.45.187.107:5055")
	other := netip.MustParseAddrPort("8.8.8.8:53")
	now := time.Unix(0, 0)
	owned := false
	w := NewWatcher(func(protocol string, port uint16) bool { return owned && protocol == "udp" && port != 5353 },
		map[netip.Addr]string{europe.Addr(): "europe", asia.Addr(): "asia"})
	w.now = func() time.Time { return now }

	// Первый пакет приходит раньше, чем сокет виден в таблице: он не теряется.
	w.Add(udpPacket(netip.AddrPortFrom(local, 40000), europe, []byte{1, 2, 3}), true)
	owned = true
	now = now.Add(200 * time.Millisecond)
	w.Add(udpPacket(netip.AddrPortFrom(local, 40000), europe, []byte{4}), true)
	w.Add(udpPacket(europe, netip.AddrPortFrom(local, 40000), []byte{9, 9}), false)
	for range 3 {
		w.Add(udpPacket(netip.AddrPortFrom(local, 40001), asia, []byte{1}), true)
	}
	// Чужой сокет отбрасывается, когда истекает ожидание владельца.
	w.Add(udpPacket(netip.AddrPortFrom(local, 5353), other, []byte{1}), true)
	now = now.Add(ownerGrace)
	w.Add(udpPacket(netip.AddrPortFrom(local, 5353), other, []byte{1}), true)

	// Переподключение с нового порта к тому же серверу складывается в один поток.
	w.Add(udpPacket(netip.AddrPortFrom(local, 40002), asia, []byte{1, 2}), true)
	w.Add(udpPacket(asia, netip.AddrPortFrom(local, 40002), []byte{1, 2, 3, 4}), false)

	flows := w.Flows()
	if len(flows) != 2 {
		t.Fatalf("got %+v", flows)
	}
	eu, as := flows[0], flows[1]
	if eu.Region != "europe" {
		eu, as = as, eu
	}
	if eu.Region != "europe" || eu.Out != 2 || eu.In != 1 || eu.Verdict != "answered" || eu.FirstOut != "010203" || eu.FirstIn != "0909" {
		t.Fatalf("europe: %+v", eu)
	}
	if as.Region != "asia" || as.Out != 4 || as.In != 1 || as.Verdict != "answered" || !slices.Equal(as.OutSizes, []int{1, 1, 1, 2}) || !slices.Equal(as.InSizes, []int{4}) {
		t.Fatalf("asia: %+v", as)
	}
}

func TestWatcherIgnoresGarbage(t *testing.T) {
	w := NewWatcher(func(string, uint16) bool { return true }, nil)
	w.Add(nil, true)
	w.Add([]byte{0x45, 0, 0}, true)
	if len(w.Flows()) != 0 {
		t.Fatal("garbage counted")
	}
}
