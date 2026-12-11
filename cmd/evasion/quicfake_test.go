package main

import (
	"testing"
	"time"

	"github.com/fitting-1c/evasion/internal/quic"
)

func TestQUICFakeFallsBackToBlock(t *testing.T) {
	f := newQUICFake()
	now := time.Unix(1000, 0)
	a, b, c := quicFlowID{ports: [4]byte{1}}, quicFlowID{ports: [4]byte{2}}, quicFlowID{ports: [4]byte{3}}
	if v, _ := f.step(a, true, now); v != quicFakeCover {
		t.Fatalf("новый поток должен получить подделку: %v", v)
	}
	if v, _ := f.step(b, true, now); v != quicFakeCover {
		t.Fatal("второй поток должен получить подделку")
	}
	if v, _ := f.step(a, true, now.Add(time.Second)); v != quicFakePass {
		t.Fatal("повтор Initial в пределах ожидания пропускается")
	}
	// Поток b открылся: дальше идут короткие пакеты.
	if v, _ := f.step(b, false, now.Add(5*time.Second)); v != quicFakePass {
		t.Fatal("открытый поток пропускается")
	}
	v, failed := f.step(a, true, now.Add(3*time.Second))
	if v != quicFakeDrop || !failed {
		t.Fatalf("Initial после срока ожидания — неудача: %v %v", v, failed)
	}
	if v, failed := f.step(a, false, now.Add(4*time.Second)); v != quicFakeDrop || failed {
		t.Fatal("несостоявшийся поток блокируется, без повторного сообщения")
	}
	if v, _ := f.step(c, true, now.Add(time.Minute)); v != quicFakeDrop {
		t.Fatal("новые потоки блокируются, пока подделка на отдыхе")
	}
	if v, _ := f.step(b, false, now.Add(time.Minute)); v != quicFakePass {
		t.Fatal("идущее видео не должно рваться")
	}
	if v, _ := f.step(c, true, now.Add(3*time.Second).Add(quicFakeRest+time.Second)); v != quicFakeCover {
		t.Fatal("после отдыха подделка пробуется снова")
	}
}

func TestQUICInitial(t *testing.T) {
	initial, ok := quic.BuildClientInitial("www.youtube.com", []byte{1, 2, 3, 4, 5, 6, 7, 8})
	if !ok || !quicInitial(initial) {
		t.Fatal("Initial v1 не распознан")
	}
	initialV2, ok := quic.BuildClientInitialV2("www.youtube.com", []byte{1, 2, 3, 4, 5, 6, 7, 8})
	if !ok || !quicInitial(initialV2) {
		t.Fatal("Initial v2 не распознан")
	}
	for _, p := range [][]byte{nil, {0x40, 0, 0, 0, 1}, {0xe0, 0, 0, 0, 1}, {0xc0, 0, 0, 0, 2}, {0xc0, 0x6b, 0x33, 0x43, 0xcf}} {
		if quicInitial(p) {
			t.Fatalf("%x принят за Initial", p)
		}
	}
}
