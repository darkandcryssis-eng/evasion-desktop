package main

import (
	"testing"
	"time"
)

func TestHelloSplitTogglesPerHost(t *testing.T) {
	now := time.Unix(1000, 0)
	h := newHelloSplit(nil)
	h.now = func() time.Time { return now }
	h.stalled("discord.com")
	if h.enabled("discord.com") {
		t.Fatal("один обрыв не должен включать способ")
	}
	now = now.Add(11 * time.Minute)
	h.stalled("discord.com")
	if h.enabled("discord.com") {
		t.Fatal("старый обрыв не считается")
	}
	h.stalled("discord.com")
	if !h.enabled("discord.com") || h.enabled("gateway.discord.gg") {
		t.Fatal("способ включается только для оборвавшегося узла")
	}
	h.stalled("discord.com")
	h.stalled("discord.com")
	if h.enabled("discord.com") {
		t.Fatal("способ, который не помог, должен выключиться")
	}
}
