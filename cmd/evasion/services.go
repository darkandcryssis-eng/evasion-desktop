package main

import (
	"fmt"
	"sort"
	"strings"
)

// Сервисы, которые можно выключить из интерфейса. У выключенного сервиса не
// перехватывается ничего: его группы не входят в радиус, а его отдельные части
// (прокси, проверки, туннель) не запускаются.
const (
	serviceDiscord   = "discord"
	serviceYouTube   = "youtube"
	serviceInstagram = "instagram"
	serviceVoiceWARP = "voice-warp"
)

var serviceNames = []string{serviceDiscord, serviceYouTube, serviceInstagram, serviceVoiceWARP}

// groupService — сервис, которому принадлежит группа конфига ("" — группа вне
// списка сервисов, она включена всегда).
func groupService(group string) string {
	switch {
	case strings.HasPrefix(group, "discord"):
		return serviceDiscord
	case group == "video" || strings.HasPrefix(group, "youtube"):
		return serviceYouTube
	case strings.HasPrefix(group, "instagram"):
		return serviceInstagram
	}
	return ""
}

func parseServicesOff(s string) (map[string]bool, error) {
	off := map[string]bool{}
	for _, name := range parseGroups(s) {
		known := false
		for _, n := range serviceNames {
			known = known || n == name
		}
		if !known {
			return nil, fmt.Errorf("неизвестный сервис %q в --services-off", name)
		}
		off[name] = true
	}
	return off, nil
}

// enabledGroups оставляет группы включённых сервисов. selected — выбор из
// --groups (пусто значит все группы конфига).
func enabledGroups(all map[string][]string, selected []string, off map[string]bool) ([]string, error) {
	if len(off) == 0 {
		return selected, nil
	}
	if len(selected) == 0 {
		for name := range all {
			selected = append(selected, name)
		}
		sort.Strings(selected)
	}
	out := make([]string, 0, len(selected))
	for _, name := range selected {
		if !off[groupService(name)] {
			out = append(out, name)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("все сервисы выключены: обходу нечего обслуживать")
	}
	return out, nil
}
