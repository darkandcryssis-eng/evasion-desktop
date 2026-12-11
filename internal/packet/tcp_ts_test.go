package packet

import (
	"encoding/binary"
	"testing"
)

func TestTCPTimestampReadWrite(t *testing.T) {
	// 20 bytes fixed TCP header + 12 bytes options (NOP, NOP, Timestamp[10])
	buf := make([]byte, 32)
	buf[12] = byte(32/4) << 4
	buf[20] = TCPOptNop
	buf[21] = TCPOptNop
	buf[22] = TCPOptTimestamp
	buf[23] = 10
	binary.BigEndian.PutUint32(buf[24:28], 0x11223344)
	binary.BigEndian.PutUint32(buf[28:32], 0x55667788)

	th, err := ParseTCPHeader(buf)
	if err != nil {
		t.Fatal(err)
	}
	tsVal, tsEcr, err := th.Timestamp()
	if err != nil {
		t.Fatalf("Timestamp: %v", err)
	}
	if tsVal != 0x11223344 || tsEcr != 0x55667788 {
		t.Fatalf("got (%#x, %#x)", tsVal, tsEcr)
	}
	if err := th.SetTimestamp(0xdeadbeef, 0x55667788); err != nil {
		t.Fatalf("SetTimestamp: %v", err)
	}
	tsVal2, tsEcr2, err := th.Timestamp()
	if err != nil || tsVal2 != 0xdeadbeef || tsEcr2 != 0x55667788 {
		t.Fatalf("after SetTimestamp: (%#x, %#x) err=%v", tsVal2, tsEcr2, err)
	}
}

func TestTCPTimestampMissingOrMalformed(t *testing.T) {
	plain := make([]byte, 20)
	plain[12] = byte(20/4) << 4
	th, err := ParseTCPHeader(plain)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := th.Timestamp(); err != ErrOptionNotFound {
		t.Fatalf("expected ErrOptionNotFound, got %v", err)
	}
	if err := th.SetTimestamp(1, 2); err != ErrOptionNotFound {
		t.Fatalf("expected ErrOptionNotFound, got %v", err)
	}
}
