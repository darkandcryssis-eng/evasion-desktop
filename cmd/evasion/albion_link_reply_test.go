package main

import (
	"testing"
	"time"
)

func TestAlbionLinkRepliedSince(t *testing.T) {
	l := newAlbionLink(nil)
	mark := time.Now()
	if l.repliedSince(mark.Add(-time.Second)) {
		t.Fatal("ответа не было")
	}
	l.answered()
	if l.repliedSince(mark.Add(-time.Second)) {
		t.Fatal("сброс отсчёта молчания — не ответ сервера")
	}
	l.replied()
	if !l.repliedSince(mark.Add(-time.Second)) {
		t.Fatal("ответ сервера не отмечен")
	}
}
