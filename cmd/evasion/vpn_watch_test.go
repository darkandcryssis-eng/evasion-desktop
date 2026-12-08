package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestWatchVPNPathNeedsStableChange(t *testing.T) {
	off, on := vpnPath{physical: 5}, vpnPath{tunnel: true, vpn: 30, physical: 5}
	// Один всплеск VPN не считается сменой пути; устойчивая смена считается.
	seq := []vpnPath{off, on, off, on, on}
	var i atomic.Int32
	detect := func() (vpnPath, bool) {
		n := int(i.Add(1)) - 1
		if n >= len(seq) {
			n = len(seq) - 1
		}
		return seq[n], true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got := make(chan [2]vpnPath, 1)
	go watchVPNPath(ctx, detect, time.Millisecond, func(from, to vpnPath) { got <- [2]vpnPath{from, to} })
	select {
	case v := <-got:
		if v[0] != off || v[1] != on {
			t.Fatalf("смена пути: %+v", v)
		}
		if n := i.Load(); n < 5 {
			t.Fatalf("смена признана после %d проверок, всплеск не отсеян", n)
		}
	case <-ctx.Done():
		t.Fatal("устойчивая смена пути не замечена")
	}
}

func TestWatchVPNPathIgnoresReadErrors(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	var n atomic.Int32
	detect := func() (vpnPath, bool) {
		if n.Add(1) == 1 {
			return vpnPath{physical: 5}, true
		}
		return vpnPath{}, false
	}
	watchVPNPath(ctx, detect, time.Millisecond, func(_, _ vpnPath) {
		t.Error("ошибка чтения маршрутов принята за смену пути")
	})
}
