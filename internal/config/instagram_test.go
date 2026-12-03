package config

import (
	"os"
	"slices"
	"testing"
)

// Instagram работает «одной кнопкой»: группа с ротацией стратегий плюс
// hosts-подмена заблокированных по IP адресов Meta на рабочие.
func TestDefaultServicesBundleInstagram(t *testing.T) {
	b, err := os.ReadFile("../../examples/config.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := parse(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range []string{"video", "discord_web", "discord_gateway", "discord_voice", "instagram"} {
		if len(cfg.Groups[group]) == 0 {
			t.Fatalf("missing group %s", group)
		}
	}
	if len(cfg.StrategiesRotation["instagram"]) == 0 {
		t.Fatal("instagram group has no strategy rotation")
	}
	if !cfg.TransportFallback.Enabled {
		t.Fatal("transport_fallback must be enabled")
	}
	need := map[string]bool{"www.instagram.com": false, "instagram.com": false, "scontent.cdninstagram.com": false, "static.cdninstagram.com": false}
	for _, e := range cfg.TransportFallback.Entries {
		if len(e.Candidates()) == 0 || len(e.Domains) == 0 {
			t.Fatalf("empty fallback entry: %+v", e)
		}
		for _, d := range e.Domains {
			if _, ok := need[d]; ok {
				need[d] = true
			}
		}
	}
	for d, ok := range need {
		if !ok {
			t.Fatalf("transport_fallback does not cover %s", d)
		}
	}
}

func TestDefaultThreadsUsesInstagramBypass(t *testing.T) {
	b, err := os.ReadFile("../../examples/config.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := parse(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"threads.com", "threads.net", "cdninstagram.com", "fbcdn.net"} {
		if !slices.Contains(cfg.Groups["instagram"], d) {
			t.Errorf("instagram group does not cover %s", d)
		}
	}
	matcher, err := cfg.DomainSet([]string{"instagram"})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"www.threads.com", "i.threads.net", "graph.threads.com", "static.cdninstagram.com", "scontent.xx.fbcdn.net"} {
		if !matcher.Matches("", host) {
			t.Errorf("instagram group does not match SNI %s", host)
		}
	}
	if matcher.Matches("", "notthreads.com") {
		t.Error("instagram group matched an unrelated SNI")
	}
	if !slices.Contains(cfg.ProbeTargets, "www.threads.com") {
		t.Error("missing Threads probe target")
	}
	for _, d := range []string{"threads.com", "www.threads.com", "threads.net", "www.threads.net", "graph.threads.com", "graph.threads.net"} {
		if !slices.ContainsFunc(cfg.TransportFallback.Entries, func(entry TransportFallbackEntry) bool {
			return len(entry.Candidates()) > 0 && slices.Contains(entry.Domains, d)
		}) {
			t.Errorf("transport_fallback does not cover %s", d)
		}
	}
}
