package main

import (
	"net/netip"
	"testing"
)

func TestAlbionTunneledKeepsAmericasDirect(t *testing.T) {
	for addr, want := range map[string]bool{
		"5.188.125.14":   false, // Americas: вход
		"5.188.125.59":   false, // Americas: игровой сервер
		"193.169.238.96": true,  // Europe
		"5.45.187.118":   true,  // Asia
		"8.8.8.8":        false,
		"92.223.84.84":   false,
	} {
		if got := albionTunneled(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: tunneled=%v, want %v", addr, got, want)
		}
	}
}
