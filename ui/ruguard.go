package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"

	sharedruguard "github.com/fitting-1c/evasion/ruguard"
)

// Защита российских сервисов. Использует единый канонический пакет
// github.com/fitting-1c/evasion/ruguard (общий с движком, без дублирования).

func applyRuGuardRules(zones, services []string) {
	sharedruguard.ApplyRules(zones, services)
}

func isRussianDomain(domain string) bool {
	return sharedruguard.IsRussian(domain)
}

// sanitizeConfig убирает российские домены из groups. changed=false — конфиг
// чист и возвращён как есть. Группа, оставшаяся без доменов, удаляется вместе
// со своей стратегией.
func sanitizeConfig(raw []byte) (out []byte, removed []string, err error) {
	var top map[string]json.RawMessage
	if err = json.Unmarshal(raw, &top); err != nil {
		return raw, nil, err
	}
	var groups map[string][]string
	if g, ok := top["groups"]; !ok || json.Unmarshal(g, &groups) != nil {
		return raw, nil, nil
	}
	var strategies map[string]json.RawMessage
	if s, ok := top["strategies"]; ok {
		_ = json.Unmarshal(s, &strategies)
	}
	for name, domains := range groups {
		kept := domains[:0:0]
		for _, d := range domains {
			if isRussianDomain(d) {
				removed = append(removed, d)
			} else {
				kept = append(kept, d)
			}
		}
		if len(kept) == 0 && len(domains) > 0 {
			delete(groups, name)
			delete(strategies, name)
			continue
		}
		groups[name] = kept
	}
	if len(removed) == 0 {
		return raw, nil, nil
	}
	sort.Strings(removed)
	if top["groups"], err = json.Marshal(groups); err != nil {
		return raw, nil, err
	}
	if strategies != nil {
		if top["strategies"], err = json.Marshal(strategies); err != nil {
			return raw, nil, err
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err = enc.Encode(top); err != nil {
		return raw, nil, err
	}
	return buf.Bytes(), removed, nil
}

// guardLayout подменяет конфиг очищенной копией, если в нём нашлись российские
// домены. Любая ошибка оставляет исходный конфиг: защита не должна мешать запуску.
func guardLayout(l layout) (layout, []string) {
	raw, err := os.ReadFile(l.Config)
	if err != nil {
		return l, nil
	}
	clean, removed, err := sanitizeConfig(raw)
	if err != nil || len(removed) == 0 {
		return l, nil
	}
	path := filepath.Join(filepath.Dir(l.Config), "config.guarded.json")
	if os.WriteFile(path, clean, 0o600) != nil {
		return l, nil
	}
	l.Config = path
	return l, removed
}
