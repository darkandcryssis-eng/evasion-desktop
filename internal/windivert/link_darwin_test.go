package windivert

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

func TestHubReplacesBPFDescriptor(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[1])
	if err := unix.SetNonblock(pair[1], true); err != nil {
		unix.Close(pair[0])
		t.Fatal(err)
	}

	hb := &hub{}
	hb.replaceLink(&link{bpf: pair[0], mtu: 1500})
	defer hb.replaceLink(nil)
	pkt := make([]byte, 20)
	pkt[0] = 0x45
	if err := hb.send(pkt); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 64)
	if n, err := unix.Read(pair[1], frame); err != nil || n != 14+len(pkt) || frame[14] != pkt[0] {
		t.Fatalf("received %d frame bytes, err %v", n, err)
	}

	hb.replaceLink(nil)
	if _, err := unix.FcntlInt(uintptr(pair[0]), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
		t.Fatalf("previous descriptor should be closed, got %v", err)
	}
	if err := hb.send(pkt); !errors.Is(err, ErrNoEthernet) {
		t.Fatalf("send without a link: got %v, want %v", err, ErrNoEthernet)
	}
}
