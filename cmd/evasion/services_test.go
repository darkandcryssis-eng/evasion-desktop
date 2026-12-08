package main

import (
	"reflect"
	"testing"
)

func TestEnabledGroups(t *testing.T) {
	all := map[string][]string{"video": nil, "discord_web": nil, "discord_voice": nil, "instagram": nil}
	got, err := enabledGroups(all, nil, nil)
	if err != nil || got != nil {
		t.Fatalf("без выключенных сервисов выбор не меняется: %v %v", got, err)
	}
	off, err := parseServicesOff("discord, voice-warp")
	if err != nil {
		t.Fatal(err)
	}
	got, err = enabledGroups(all, nil, off)
	if err != nil || !reflect.DeepEqual(got, []string{"instagram", "video"}) {
		t.Fatalf("got %v %v", got, err)
	}
	got, _ = enabledGroups(all, []string{"discord_web", "video"}, off)
	if !reflect.DeepEqual(got, []string{"video"}) {
		t.Fatalf("got %v", got)
	}
	if _, err := enabledGroups(all, nil, map[string]bool{"discord": true, "youtube": true, "instagram": true}); err == nil {
		t.Fatal("ожидалась ошибка: выключено всё")
	}
	if _, err := parseServicesOff("spotify"); err == nil {
		t.Fatal("ожидалась ошибка на неизвестном сервисе")
	}
}
