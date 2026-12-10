package config

import "testing"

func TestBYOGatewayOptInAndLoopback(t *testing.T) {
	for _, tc := range []struct {
		input   string
		enabled bool
		valid   bool
	}{
		{`{}`, false, true},
		{`{"byo_gateway":{"type":"xray","endpoint":"127.0.0.1:1080"}}`, false, true},
		{`{"byo_gateway":{"enabled":true,"type":"hysteria2","endpoint":"[::1]:1080"}}`, true, true},
		{`{"byo_gateway":{"enabled":true,"type":"amneziawg","endpoint":"127.0.0.1:1080"}}`, true, true},
		{`{"byo_gateway":{"enabled":true,"type":"socks5","endpoint":"192.0.2.1:1080"}}`, false, false},
		{`{"byo_gateway":{"enabled":true,"type":"socks5","endpoint":"127.0.0.1:0"}}`, false, false},
	} {
		cfg, err := parse([]byte(tc.input))
		if (err == nil) != tc.valid || err == nil && cfg.BYOGateway.Enabled != tc.enabled {
			t.Fatalf("%s: cfg=%+v, err=%v", tc.input, cfg, err)
		}
	}
}
