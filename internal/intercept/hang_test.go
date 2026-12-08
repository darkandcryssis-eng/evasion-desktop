package intercept

import (
	"context"
	"testing"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
)

func TestHangWatchFiresOnceForStuckPacket(t *testing.T) {
	e := buildEngine(t, capture.NewSyntheticSource(), &capture.SyntheticSink{}, fixedParser("example.com"), fakeProvider{})
	fired := make(chan time.Duration, 4)
	e.onHang = func(stuck time.Duration) { fired <- stuck }
	e.hangAfter = 50 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	e.busySince.Store(time.Now().UnixNano())
	go e.watchHang(ctx)
	select {
	case stuck := <-fired:
		if stuck < e.hangAfter {
			t.Fatalf("сторож сработал раньше порога: %v", stuck)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("сторож не заметил застрявший пакет")
	}
	select {
	case <-fired:
		t.Fatal("сторож обязан сработать один раз")
	case <-time.After(150 * time.Millisecond):
	}
}

func TestHangWatchIgnoresIdleLoop(t *testing.T) {
	e := buildEngine(t, capture.NewSyntheticSource(), &capture.SyntheticSink{}, fixedParser("example.com"), fakeProvider{})
	fired := make(chan time.Duration, 1)
	e.onHang = func(stuck time.Duration) { fired <- stuck }
	e.hangAfter = 30 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.watchHang(ctx)

	deadline := time.Now().Add(150 * time.Millisecond)
	for time.Now().Before(deadline) {
		e.handleWatched(ctx, packetV4(t, helloPayload, 0))
		time.Sleep(time.Millisecond)
	}
	select {
	case <-fired:
		t.Fatal("простаивающий цикл и быстрые пакеты не должны будить сторожа")
	default:
	}
}
