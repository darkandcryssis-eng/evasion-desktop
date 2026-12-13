package main

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestWatchProxyVPN(t *testing.T) {
	on, off := proxyVPN{proxy: "127.0.0.1:10809"}, proxyVPN{}
	// Одиночный всплеск не считается сменой; устойчивая смена сообщается один раз.
	steps := []proxyVPN{off, on, off, on, on, on, off, off}
	var mu sync.Mutex
	i := 0
	var got []proxyVPN
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	detect := func() proxyVPN {
		mu.Lock()
		defer mu.Unlock()
		if i >= len(steps) {
			select {
			case <-done:
			default:
				close(done)
			}
			return steps[len(steps)-1]
		}
		i++
		return steps[i-1]
	}
	go watchProxyVPN(ctx, detect(), detect, time.Millisecond, func(v proxyVPN) {
		mu.Lock()
		got = append(got, v)
		mu.Unlock()
	})
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("сторож не дошёл до конца")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 || got[0] != on || got[1] != off {
		t.Fatalf("смены: %v", got)
	}
}
