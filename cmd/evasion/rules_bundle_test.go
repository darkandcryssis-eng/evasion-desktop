package main

import (
	"encoding/json"
	"net/netip"
	"slices"
	"testing"

	"github.com/fitting-1c/evasion/internal/config"
	"github.com/fitting-1c/evasion/internal/ruguard"
	"github.com/fitting-1c/evasion/internal/rulesbundle"
	"github.com/fitting-1c/evasion/internal/strategy"
	"github.com/fitting-1c/evasion/internal/tunnel"
)

func TestApplyRulesBundleWiresAllSubsystems(t *testing.T) {
	// Save and restore global state mutated by applyRulesBundle.
	origHosts := append([]string(nil), tunnel.WARPFallbackHosts...)
	origPorts := append([]int(nil), tunnel.WARPFallbackPorts...)
	origTGPorts := append([]int(nil), tunnel.WARPTelegramPorts...)
	t.Cleanup(func() {
		ruguard.ApplyRules(nil, nil)
		tunnel.SetWARPPools(origHosts, origPorts, origTGPorts)
		applyWARPEndpointPrefixes(nil)
		_ = setStarterStrategies(nil)
		strategy.SetFakeVariantHosts(nil)
	})

	b := &rulesbundle.Bundle{
		SchemaVersion: 1,
		Version:       42,
		IssuedAt:      "2026-06-01T00:00:00Z",
		TTLSeconds:    86400,
		Groups: map[string][]string{
			"discord":  {"discord.new.example", "vk.com"}, // vk.com must be filtered by ruguard
			"newgroup": {"example.org"},
		},
		SafeIPs: []rulesbundle.SafeIPEntry{
			{Domains: []string{"discord.com"}, SafeIPs: []string{"162.159.135.232"}},
			{Domains: []string{"new.example"}, SafeIPs: []string{"198.51.100.10"}},
		},
		RuGuard: rulesbundle.RuGuardRules{
			Zones:    []string{".example-ru-zone"},
			Services: []string{"custom-ru.example"},
		},
		WARPPools: rulesbundle.WARPPools{
			Hosts:         []string{"162.159.193.99"},
			Prefixes:      []string{"198.51.100.0/24"},
			Ports:         []int{2408, 4500},
			TelegramPorts: []int{2408},
		},
		StarterStrategies: []rulesbundle.StarterStrategy{
			{
				Name:     "bundle-split-sni",
				Strategy: json.RawMessage(`{"rules":[{"direction":"outbound","trigger":{"match":"client_hello"},"action":{"kind":"fragment","params":{"proto":"tcp","at":"inside_sni","order":"forward"},"left":{"kind":"send"},"right":{"kind":"send"}}}]}`),
			},
		},
		SNICandidates: rulesbundle.SNICandidates{
			FakeTLS: []string{"www.google.com", "custom-sni.example"},
		},
	}

	cfg := &config.Config{
		Groups: map[string][]string{
			"discord": {"discord.com"},
		},
		TransportFallback: config.TransportFallback{
			Enabled: true,
			Entries: []config.TransportFallbackEntry{
				{Domains: []string{"discord.com"}, SafeIPs: []string{"162.159.128.233"}},
			},
		},
	}

	applyRulesBundle(cfg, b, nil)

	// 1. RuGuard: both built-in floor and bundle additions active.
	if !ruguard.IsRussian("gosuslugi.ru") {
		t.Fatal("built-in ruguard floor weakened")
	}
	if !ruguard.IsRussian("sub.custom-ru.example") {
		t.Fatal("bundle ruguard service not applied")
	}
	if !ruguard.IsRussian("site.example-ru-zone") {
		t.Fatal("bundle ruguard zone not applied")
	}

	// 2. Domain groups merged without admitting Russian domains.
	foundNew := false
	for _, d := range cfg.Groups["discord"] {
		if d == "vk.com" {
			t.Fatal("russian domain vk.com leaked into discord group")
		}
		if d == "discord.new.example" {
			foundNew = true
		}
	}
	if !foundNew {
		t.Fatalf("discord.new.example not merged into discord group: %v", cfg.Groups["discord"])
	}
	if len(cfg.Groups["newgroup"]) != 1 || cfg.Groups["newgroup"][0] != "example.org" {
		t.Fatalf("newgroup not added: %v", cfg.Groups["newgroup"])
	}

	// 3. Safe IPs merged and new entry appended.
	if len(cfg.TransportFallback.Entries) != 2 {
		t.Fatalf("safe_ips entries = %d, want 2", len(cfg.TransportFallback.Entries))
	}
	if len(cfg.TransportFallback.Entries[0].SafeIPs) != 2 {
		t.Fatalf("discord safe_ips = %v, want 2 entries", cfg.TransportFallback.Entries[0].SafeIPs)
	}

	// 4. WARP pools and prefixes applied.
	if len(tunnel.WARPFallbackHosts) != 1 || tunnel.WARPFallbackHosts[0] != "162.159.193.99" {
		t.Fatalf("WARPFallbackHosts = %v", tunnel.WARPFallbackHosts)
	}
	if !warpEndpointAddr(netip.MustParseAddr("198.51.100.42")) {
		t.Fatal("bundle WARP endpoint prefix not recognized")
	}
	if !warpEndpointAddr(netip.MustParseAddr("162.159.192.1")) {
		t.Fatal("built-in WARP endpoint prefix lost")
	}

	// 5. Starter strategies replaced.
	starters, err := starterCandidates()
	if err != nil {
		t.Fatalf("starterCandidates: %v", err)
	}
	if len(starters) != 1 || starters[0].Name != "bundle-split-sni" {
		t.Fatalf("starters = %v, want [bundle-split-sni]", starters)
	}

	// 6. Fake TLS SNI candidates applied.
	hello, ok := strategy.FakePresetBounded(strategy.PresetTLSGoogle, 517, 1, true)
	if !ok || len(hello) == 0 {
		t.Fatal("FakePresetBounded failed with bundle SNI candidates")
	}
}

func TestMergeSafeIPsExpandedGroupAndPartialOverlap(t *testing.T) {
	// 1. Expanded group: existing hosts must receive the new IP too, alongside the added host.
	expanded := config.TransportFallback{
		Enabled: true,
		Entries: []config.TransportFallbackEntry{
			{Domains: []string{"discord.com", "discordapp.com"}, SafeIPs: []string{"162.159.135.232"}},
		},
	}
	mergeSafeIPs(&expanded, []rulesbundle.SafeIPEntry{
		{Domains: []string{"discord.com", "discordapp.com", "discord.gg"}, SafeIPs: []string{"162.159.136.232"}},
	})
	ipsByDomain := func(tf config.TransportFallback) map[string][]string {
		out := make(map[string][]string)
		for _, e := range tf.Entries {
			for _, d := range e.Domains {
				if _, dup := out[d]; dup {
					t.Fatalf("duplicate domain %q across TransportFallback entries: %+v", d, tf.Entries)
				}
				out[d] = append([]string(nil), e.SafeIPs...)
			}
		}
		return out
	}
	gotExp := ipsByDomain(expanded)
	for _, d := range []string{"discord.com", "discordapp.com"} {
		if !slices.Contains(gotExp[d], "162.159.135.232") || !slices.Contains(gotExp[d], "162.159.136.232") {
			t.Fatalf("%s IPs = %v, want both old and new IPs", d, gotExp[d])
		}
	}
	if !slices.Contains(gotExp["discord.gg"], "162.159.136.232") {
		t.Fatalf("discord.gg IPs = %v, want new IP", gotExp["discord.gg"])
	}

	// 2. Partial overlap: non-overlapping siblings must not be polluted with unrelated IPs.
	tf := config.TransportFallback{
		Enabled: true,
		Entries: []config.TransportFallbackEntry{
			{Domains: []string{"instagram.com", "fbcdn.net"}, SafeIPs: []string{"157.240.1.174"}},
			{Domains: []string{"facebook.com", "fb.com"}, SafeIPs: []string{"157.240.2.35"}},
		},
	}
	mergeSafeIPs(&tf, []rulesbundle.SafeIPEntry{
		{Domains: []string{"instagram.com", "facebook.com", "threads.net"}, SafeIPs: []string{"157.240.9.9"}},
	})
	got := ipsByDomain(tf)
	if slices.Contains(got["fbcdn.net"], "157.240.9.9") || slices.Contains(got["fbcdn.net"], "157.240.2.35") {
		t.Fatalf("fbcdn.net polluted with unrelated IPs: %v", got["fbcdn.net"])
	}
	if slices.Contains(got["fb.com"], "157.240.9.9") || slices.Contains(got["fb.com"], "157.240.1.174") {
		t.Fatalf("fb.com polluted with unrelated IPs: %v", got["fb.com"])
	}
	if !slices.Contains(got["instagram.com"], "157.240.1.174") || !slices.Contains(got["instagram.com"], "157.240.9.9") || slices.Contains(got["instagram.com"], "157.240.2.35") {
		t.Fatalf("instagram.com IPs = %v, want [157.240.1.174, 157.240.9.9]", got["instagram.com"])
	}
	if !slices.Contains(got["facebook.com"], "157.240.2.35") || !slices.Contains(got["facebook.com"], "157.240.9.9") || slices.Contains(got["facebook.com"], "157.240.1.174") {
		t.Fatalf("facebook.com IPs = %v, want [157.240.2.35, 157.240.9.9]", got["facebook.com"])
	}
	if len(got["threads.net"]) != 1 || got["threads.net"][0] != "157.240.9.9" {
		t.Fatalf("threads.net IPs = %v, want [157.240.9.9]", got["threads.net"])
	}

	// 3. No-op overlap (incoming adds no new IPs): must not split or change Domains[0].
	noop := config.TransportFallback{
		Enabled: true,
		Entries: []config.TransportFallbackEntry{
			{SafeIP: "157.240.1.174", Domains: []string{"scontent.cdninstagram.com", "static.cdninstagram.com"}},
		},
	}
	mergeSafeIPs(&noop, []rulesbundle.SafeIPEntry{
		{Domains: []string{"scontent.cdninstagram.com"}, SafeIPs: []string{"157.240.1.174"}},
	})
	if len(noop.Entries) != 1 || noop.Entries[0].Domains[0] != "scontent.cdninstagram.com" || len(noop.Entries[0].Domains) != 2 {
		t.Fatalf("no-op overlap mutated existing entry: %+v", noop.Entries)
	}
}

func TestRuGuardProtectsSubdomainOfGroupedParent(t *testing.T) {
	t.Cleanup(func() { ruguard.ApplyRules(nil, nil) })

	cfg := &config.Config{
		Groups: map[string][]string{
			"video": {"example.org"},
		},
	}
	b := &rulesbundle.Bundle{
		RuGuard: rulesbundle.RuGuardRules{
			Services: []string{"ru-protected.example.org"},
		},
	}
	applyRulesBundle(cfg, b, nil)

	ds, err := cfg.DomainSet([]string{"video"})
	if err != nil {
		t.Fatalf("DomainSet: %v", err)
	}
	if !ds.Matches("app.example.org", "app.example.org") {
		t.Fatal("expected non-protected sibling subdomain to match")
	}
	if ds.Matches("ru-protected.example.org", "ru-protected.example.org") {
		t.Fatal("ruguard-protected subdomain matched grouped parent domain")
	}
}
