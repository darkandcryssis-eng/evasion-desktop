package main

import "testing"

func TestForeignProxy(t *testing.T) {
	cases := []struct {
		s    internetSettings
		want string
	}{
		{internetSettings{}, ""},
		{internetSettings{ProxyEnable: 1, ProxyServer: "127.0.0.1:10809"}, "127.0.0.1:10809"},
		{internetSettings{ProxyEnable: 0, ProxyServer: "127.0.0.1:10809"}, ""},
		{internetSettings{AutoConfigURL: "http://127.0.0.1:1987/proxy.pac?v=3"}, ""},
		{internetSettings{AutoConfigURL: "http://127.0.0.1:2080/pac"}, "http://127.0.0.1:2080/pac"},
	}
	for _, c := range cases {
		if got := foreignProxy(c.s); got != c.want {
			t.Errorf("foreignProxy(%+v) = %q, want %q", c.s, got, c.want)
		}
	}
}
