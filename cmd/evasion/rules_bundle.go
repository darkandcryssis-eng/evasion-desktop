package main

import (
	"log/slog"
	"path/filepath"
	"strings"
	"time"

	"github.com/fitting-1c/evasion/internal/config"
	"github.com/fitting-1c/evasion/internal/ruguard"
	"github.com/fitting-1c/evasion/internal/rulesbundle"
	"github.com/fitting-1c/evasion/internal/strategy"
	"github.com/fitting-1c/evasion/internal/tunnel"
)

// loadEngineRulesBundle loads a verified rules-bundle.json from bundlePath (if
// specified) or from the local rules store under stateDir, always falling back
// to last-known-good or the embedded bootstrap bundle.
func loadEngineRulesBundle(bundlePath, stateDir string) (*rulesbundle.Bundle, rulesbundle.Status, error) {
	if p := strings.TrimSpace(bundlePath); p != "" {
		b, err := rulesbundle.LoadVerifiedFile(p, rulesbundle.RulesPublicKey)
		if err == nil {
			return b, rulesbundle.Status{
				Version:   b.Version,
				Source:    "file",
				ExpiresAt: b.ExpiresAt,
				Stale:     b.IsExpired(time.Now().UTC()),
			}, nil
		}
		// Verification failed on explicit path: fall back to LKG / bootstrap.
		fallback, st, ferr := loadStoreOrBootstrap(stateDir)
		if ferr != nil {
			return nil, rulesbundle.Status{}, err
		}
		return fallback, st, err
	}
	return loadStoreOrBootstrap(stateDir)
}

func loadStoreOrBootstrap(stateDir string) (*rulesbundle.Bundle, rulesbundle.Status, error) {
	if strings.TrimSpace(stateDir) != "" {
		store := rulesbundle.NewStore(filepath.Join(stateDir, "rules"), rulesbundle.RulesPublicKey)
		if b, st, err := store.LoadActive(); err == nil {
			return b, st, nil
		}
	}
	b, err := rulesbundle.DefaultBootstrap()
	if err != nil {
		return nil, rulesbundle.Status{}, err
	}
	return b, rulesbundle.Status{
		Version:   b.Version,
		Source:    "bootstrap",
		ExpiresAt: b.ExpiresAt,
	}, nil
}

// applyRulesBundle applies all sections of a verified rules bundle to the
// engine config and runtime subsystems.
func applyRulesBundle(cfg *config.Config, b *rulesbundle.Bundle, logger *slog.Logger) {
	if b == nil {
		return
	}

	// 1. RuGuard (built-in rules stay as an immutable safety floor).
	ruguard.ApplyRules(b.RuGuard.Zones, b.RuGuard.Services)

	// 2. WARP pools and endpoint prefixes.
	tunnel.SetWARPPools(b.WARPPools.Hosts, b.WARPPools.Ports, b.WARPPools.TelegramPorts)
	applyWARPEndpointPrefixes(b.WARPPools.Prefixes)

	// 3. Starter strategies for blockcheck / auto-probing.
	if err := setStarterStrategies(b.StarterStrategies); err != nil && logger != nil {
		logger.Warn("rules bundle starter strategies ignored", "err", err)
	}

	// 4. Fake TLS SNI candidates.
	if len(b.SNICandidates.FakeTLS) > 0 {
		strategy.SetFakeVariantHosts(b.SNICandidates.FakeTLS)
	}

	if cfg == nil {
		return
	}

	// 5. Domain groups: merge bundle domains into cfg.Groups without removing
	// user-configured groups or domains, and never admitting Russian domains.
	if len(b.Groups) > 0 {
		if cfg.Groups == nil {
			cfg.Groups = make(map[string][]string, len(b.Groups))
		}
		for group, domains := range b.Groups {
			existing := make(map[string]struct{}, len(cfg.Groups[group]))
			for _, d := range cfg.Groups[group] {
				existing[strings.ToLower(strings.TrimSpace(d))] = struct{}{}
			}
			for _, d := range domains {
				norm := strings.ToLower(strings.TrimSpace(d))
				if norm == "" || ruguard.IsRussian(norm) {
					continue
				}
				if _, ok := existing[norm]; ok {
					continue
				}
				cfg.Groups[group] = append(cfg.Groups[group], norm)
				existing[norm] = struct{}{}
			}
		}
	}

	// 6. Safe IPs for transport fallback: merge into existing entries by domain
	// set or append new entries.
	if len(b.SafeIPs) > 0 {
		mergeSafeIPs(&cfg.TransportFallback, b.SafeIPs)
	}
}

func mergeSafeIPs(tf *config.TransportFallback, entries []rulesbundle.SafeIPEntry) {
	for _, incoming := range entries {
		inSet := make(map[string]struct{}, len(incoming.Domains))
		for _, d := range incoming.Domains {
			if norm := strings.ToLower(strings.TrimSpace(d)); norm != "" {
				inSet[norm] = struct{}{}
			}
		}
		if len(inSet) == 0 {
			continue
		}

		matched := make(map[string]struct{}, len(inSet))
		var split []config.TransportFallbackEntry
		for i := range tf.Entries {
			var kept, shared []string
			for _, d := range tf.Entries[i].Domains {
				norm := strings.ToLower(strings.TrimSpace(d))
				if norm == "" {
					continue
				}
				if _, ok := inSet[norm]; ok {
					shared = append(shared, d)
					matched[norm] = struct{}{}
				} else {
					kept = append(kept, d)
				}
			}
			if len(shared) == 0 {
				continue
			}
			existingIPs := append([]string(nil), tf.Entries[i].SafeIPs...)
			if tf.Entries[i].SafeIP != "" {
				existingIPs = append([]string{tf.Entries[i].SafeIP}, existingIPs...)
			}
			addedIPs := missingStrings(existingIPs, incoming.SafeIPs)
			if len(addedIPs) == 0 {
				// Entry already has every incoming IP; do not split or disturb
				// its domain ordering (withoutDirect keys on Domains[0]).
				continue
			}
			if len(kept) == 0 {
				// Existing entry's domains are all covered by incoming (exact
				// match or expanded group): append new fallback IPs in place.
				tf.Entries[i].SafeIPs = append(tf.Entries[i].SafeIPs, addedIPs...)
				continue
			}
			// Partial overlap with genuinely new IPs: keep non-overlapping
			// domains on their original IPs and split the overlapping subset
			// so only explicitly named domains receive the new fallback IPs.
			tf.Entries[i].Domains = kept
			mergedIPs := append(append([]string(nil), tf.Entries[i].SafeIPs...), addedIPs...)
			split = append(split, config.TransportFallbackEntry{
				SafeIP:  tf.Entries[i].SafeIP,
				SafeIPs: mergedIPs,
				Domains: shared,
			})
		}
		tf.Entries = append(tf.Entries, split...)

		var fresh []string
		seenFresh := make(map[string]struct{}, len(inSet))
		for _, d := range incoming.Domains {
			norm := strings.ToLower(strings.TrimSpace(d))
			if norm == "" {
				continue
			}
			if _, ok := matched[norm]; ok {
				continue
			}
			if _, dup := seenFresh[norm]; dup {
				continue
			}
			seenFresh[norm] = struct{}{}
			fresh = append(fresh, norm)
		}
		if len(fresh) > 0 {
			tf.Entries = append(tf.Entries, config.TransportFallbackEntry{
				Domains: fresh,
				SafeIPs: append([]string(nil), incoming.SafeIPs...),
			})
		}
	}
}

func missingStrings(existing, candidates []string) []string {
	seen := make(map[string]struct{}, len(existing))
	for _, s := range existing {
		seen[strings.ToLower(strings.TrimSpace(s))] = struct{}{}
	}
	var added []string
	for _, s := range candidates {
		norm := strings.ToLower(strings.TrimSpace(s))
		if norm == "" {
			continue
		}
		if _, ok := seen[norm]; ok {
			continue
		}
		added = append(added, s)
		seen[norm] = struct{}{}
	}
	return added
}
