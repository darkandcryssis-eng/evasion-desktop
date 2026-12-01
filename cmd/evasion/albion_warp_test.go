package main

import (
	"net/netip"
	"strings"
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

func TestAlbionInjectedCountsReplyOnce(t *testing.T) {
	var a albionInjected
	reply := []byte("reply")
	if a.seen(reply) {
		t.Fatal("неотмеченный пакет считается учтённым")
	}
	a.mark(reply)
	a.mark(reply)
	if !a.seen(reply) || !a.seen(reply) || a.seen(reply) {
		t.Fatal("две отметки должны снять ровно две копии")
	}
}

func TestAlbionRouteFilterCoversOnlyTunneledRegions(t *testing.T) {
	got := albionRouteFilter()
	for _, want := range []string{"udp and ", "193.169.238.0", "5.45.187.0"} {
		if !strings.Contains(got, want) {
			t.Fatalf("фильтр %q без %q", got, want)
		}
	}
	if strings.Contains(got, "5.188.125.") {
		t.Fatalf("фильтр %q захватывает Americas", got)
	}
}
