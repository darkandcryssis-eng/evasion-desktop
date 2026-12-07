package wssize

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/fitting-1c/evasion/internal/packet"
)

var server = netip.MustParseAddr("142.250.74.14")

func segment(t *testing.T, src netip.Addr, flags uint8, window uint16) []byte {
	t.Helper()
	b := make([]byte, 40)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:], 40)
	b[8] = 57
	b[9] = 6
	s := src.As4()
	copy(b[12:16], s[:])
	copy(b[16:20], []byte{192, 168, 1, 10})
	tcp := b[20:]
	binary.BigEndian.PutUint16(tcp[0:], 443)
	binary.BigEndian.PutUint16(tcp[2:], 50000)
	tcp[12] = 5 << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:], window)
	d, err := packet.Dissect(b)
	if err != nil || !d.RecomputeChecksums(b) {
		t.Fatalf("тестовый пакет не собран: %v", err)
	}
	return b
}

func window(t *testing.T, b []byte) uint16 {
	t.Helper()
	d, err := packet.Dissect(b)
	if err != nil {
		t.Fatal(err)
	}
	if !d.VerifyChecksums(b) {
		t.Fatal("контрольные суммы не сходятся")
	}
	tcp, _ := d.TCP(b)
	return tcp.Window()
}

func TestApplyClampsSynAckOnly(t *testing.T) {
	c := New(40, nil)
	synAck := segment(t, server, flagSYN|flagACK, 64240)
	if !c.Apply(synAck) || window(t, synAck) != 40 {
		t.Fatalf("SYN-ACK не зажат: окно %d", window(t, synAck))
	}
	for name, flags := range map[string]uint8{"ack": flagACK, "syn": flagSYN, "rst": flagRST | flagACK, "syn-rst": flagSYN | flagACK | flagRST} {
		b := segment(t, server, flags, 64240)
		if c.Apply(b) || window(t, b) != 64240 {
			t.Errorf("%s: пакет изменён", name)
		}
	}
	small := segment(t, server, flagSYN|flagACK, 30)
	if c.Apply(small) || window(t, small) != 30 {
		t.Error("окно меньше предела увеличено или изменено")
	}
}

func TestApplyRespectsMatch(t *testing.T) {
	c := New(40, func(a netip.Addr) bool { return a == server })
	other := segment(t, netip.MustParseAddr("1.1.1.1"), flagSYN|flagACK, 64240)
	if c.Apply(other) {
		t.Fatal("зажат адрес вне радиуса")
	}
	if !c.Apply(segment(t, server, flagSYN|flagACK, 64240)) {
		t.Fatal("адрес из радиуса не зажат")
	}
}

func TestResetAfterClampExcludesAddress(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(40, nil)
	c.now = func() time.Time { return now }

	c.OnReset(server)
	if c.Excluded(server) {
		t.Fatal("RST без зажима исключил адрес")
	}
	c.Apply(segment(t, server, flagSYN|flagACK, 64240))
	now = now.Add(time.Second)
	c.OnReset(netip.AddrFrom16(server.As16()))
	if !c.Excluded(server) {
		t.Fatal("RST после зажима не исключил адрес")
	}
	b := segment(t, server, flagSYN|flagACK, 64240)
	if c.Apply(b) {
		t.Fatal("исключённый адрес снова зажат")
	}
	now = now.Add(excludeFor)
	if !c.Apply(b) {
		t.Fatal("исключение не истекло")
	}
}

func TestLateResetIgnored(t *testing.T) {
	now := time.Unix(1000, 0)
	c := New(40, nil)
	c.now = func() time.Time { return now }
	c.Apply(segment(t, server, flagSYN|flagACK, 64240))
	now = now.Add(resetWindow + time.Second)
	c.OnReset(server)
	if c.Excluded(server) {
		t.Fatal("поздний RST исключил адрес")
	}
}

func TestNilClamp(t *testing.T) {
	var c *Clamp
	if c.Apply(segment(t, server, flagSYN|flagACK, 64240)) || c.Excluded(server) {
		t.Fatal("nil-зажим что-то сделал")
	}
	c.OnReset(server)
}
