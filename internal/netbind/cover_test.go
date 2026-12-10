package netbind

import (
	"context"
	"net"
	"net/netip"
	"testing"
)

func TestNewHostRouteAndMask(t *testing.T) {
	a := Adapter{Index: 7, GatewayIP: netip.MustParseAddr("192.168.1.1"), Metric: 25}
	r, err := NewHostRoute(a, netip.MustParsePrefix("10.20.30.40/24"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Dest.String() != "10.20.30.0/24" || r.Gateway != a.GatewayIP || r.IfIndex != 7 || r.Metric != 25 {
		t.Fatalf("%+v", r)
	}
	for prefix, mask := range map[string]string{"1.2.3.4/32": "255.255.255.255", "1.2.0.0/16": "255.255.0.0", "1.2.3.0/27": "255.255.255.224"} {
		r, err := NewHostRoute(a, netip.MustParsePrefix(prefix))
		if err != nil || r.Mask().String() != mask {
			t.Fatalf("%s: %v %v", prefix, r.Mask(), err)
		}
	}
	bad := []struct {
		a    Adapter
		dest netip.Prefix
	}{
		{a, netip.Prefix{}},
		{a, netip.MustParsePrefix("2001:db8::/64")},
		{a, netip.MustParsePrefix("10.0.0.0/8")},
		{Adapter{Index: 7}, netip.MustParsePrefix("1.2.3.4/32")},
		{Adapter{GatewayIP: a.GatewayIP}, netip.MustParsePrefix("1.2.3.4/32")},
	}
	for _, c := range bad {
		if _, err := NewHostRoute(c.a, c.dest); err == nil {
			t.Fatalf("принято: %+v %v", c.a, c.dest)
		}
	}
}

func TestDialerUsesIPv4ForTCP(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			c.Close()
		}
	}()
	c, err := Dialer(0)(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if c.RemoteAddr().Network() != "tcp" || !netip.MustParseAddrPort(c.RemoteAddr().String()).Addr().Is4() {
		t.Fatal(c.RemoteAddr())
	}
	c.Close()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	u, err := Dialer(0)(context.Background(), "udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	u.Close()
}
