// Package ruguard delegates to the canonical shared github.com/fitting-1c/evasion/ruguard
// package so engine and UI share one unified RF protection list with zero drift.
package ruguard

import shared "github.com/fitting-1c/evasion/ruguard"

// ApplyRules installs additional Russian zones and service domains from a signed
// rules bundle while preserving the built-in floor.
func ApplyRules(zones, services []string) { shared.ApplyRules(zones, services) }

// IsRussian reports whether domain belongs to protected Russian zones or services.
func IsRussian(domain string) bool { return shared.IsRussian(domain) }
