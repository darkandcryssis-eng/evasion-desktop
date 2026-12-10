package gameproxy

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
)

// fakeSOCKS отвечает на одно согласование заданными байтами.
func fakeSOCKS(t *testing.T, greeting, reply []byte) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 3)
		if _, err := io.ReadFull(c, buf); err != nil {
			return
		}
		_, _ = c.Write(greeting)
		if len(greeting) < 2 || greeting[1] != 0 {
			return
		}
		req := make([]byte, 10)
		if _, err := io.ReadFull(c, req); err != nil {
			return
		}
		_, _ = c.Write(reply)
	}()
	return ln.Addr().String()
}

func TestSOCKSReplyAddressKinds(t *testing.T) {
	target := netip.MustParseAddrPort("1.2.3.4:5000")
	ok := []byte{5, 0}
	cases := []struct {
		name  string
		reply []byte
		want  string
	}{
		{"IPv4", []byte{5, 0, 0, 1, 10, 0, 0, 9, 0x13, 0x88}, "10.0.0.9:5000"},
		{"IPv6", append(append([]byte{5, 0, 0, 4}, netip.MustParseAddr("2001:db8::7").AsSlice()...), 0, 80), "[2001:db8::7]:80"},
		{"имя-адрес", append(append([]byte{5, 0, 0, 3, 9}, "127.0.0.5"...), 0, 81), "127.0.0.5:81"},
		{"имя", append(append([]byte{5, 0, 0, 3, 9}, "localhost"...), 0, 82), ":82"},
		{"0.0.0.0", []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 83}, "127.0.0.1:83"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			conn, bound, err := socks(context.Background(), fakeSOCKS(t, ok, c.reply), 3, target)
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
			if c.name == "имя" {
				if !bound.Addr().IsLoopback() || bound.Port() != 82 {
					t.Fatal(bound)
				}
				return
			}
			if bound.String() != c.want {
				t.Fatalf("bound=%s want %s", bound, c.want)
			}
		})
	}
}

func TestSOCKSRejectsBrokenReplies(t *testing.T) {
	target := netip.MustParseAddrPort("[2001:db8::1]:5000")
	ok := []byte{5, 0}
	cases := map[string][2][]byte{
		"отказ авторизации":    {{5, 0xff}, nil},
		"короткое приветствие": {{5}, nil},
		"отказ команды":        {ok, {5, 1, 0, 1}},
		"неизвестный вид":      {ok, {5, 0, 0, 9, 1, 2, 3, 4, 0, 1}},
		"обрезанный IPv4":      {ok, {5, 0, 0, 1, 1, 2}},
		"пустое имя":           {ok, {5, 0, 0, 3, 0}},
		"обрезанное имя":       {ok, {5, 0, 0, 3, 5, 'a'}},
		"без порта":            {ok, {5, 0, 0, 1, 1, 2, 3, 4}},
		"нерешаемое имя":       {ok, append(append([]byte{5, 0, 0, 3, 12}, "nope.invalid"...), 0, 1)},
		"короткий ответ":       {ok, {5, 0}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			// Запрос IPv6 длиннее 10 байт: сервер читает первые 10 и отвечает.
			if conn, _, err := socks(context.Background(), fakeSOCKS(t, c[0], c[1]), 1, target); err == nil {
				conn.Close()
				t.Fatal("принято")
			}
		})
	}
	ln, _ := net.Listen("tcp4", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	if _, _, err := socks(context.Background(), addr, 1, target); err == nil {
		t.Fatal("закрытый порт")
	}
}

func TestSOCKSUnspecifiedWithNamedProxy(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()
	addr := fakeSOCKS(t, []byte{5, 0}, []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 1})
	_, realPort, _ := net.SplitHostPort(addr)
	_ = port
	if _, _, err := socks(context.Background(), net.JoinHostPort("localhost", realPort), 3, netip.MustParseAddrPort("1.2.3.4:1")); err == nil {
		t.Fatal("0.0.0.0 от прокси с именем вместо адреса")
	}
}

func TestDatagramAndProxyHelpers(t *testing.T) {
	v6 := netip.MustParseAddrPort("[2001:db8::2]:53")
	frame := append([]byte{0, 0, 0}, encodeAddress(v6)...)
	frame = append(frame, 'x')
	got, payload, ok := decodeDatagram(frame)
	if !ok || got != v6 || string(payload) != "x" {
		t.Fatalf("%v %q %v", got, payload, ok)
	}
	for _, bad := range [][]byte{{0, 0, 0}, {1, 0, 0, 1}, {0, 0, 0, 3, 1}, {0, 0, 0, 4, 1, 2}} {
		if _, _, ok := decodeDatagram(bad); ok {
			t.Fatalf("принято %v", bad)
		}
	}
	for s, want := range map[string]bool{
		"127.0.0.1:1080": true, "[::1]:9": true, "10.0.0.1:1080": false,
		"127.0.0.1:0": false, "127.0.0.1:70000": false, "127.0.0.1:x": false,
		"localhost:1080": false, "nohostport": false,
	} {
		if loopbackProxy(s) != want {
			t.Errorf("%s: %v", s, !want)
		}
	}
}
