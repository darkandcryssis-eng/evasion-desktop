// Package rulesbundle implements the signed, data-only rules-bundle.json
// hot-update channel.
//
// Bundles carry declarative data only (domain lists, safe_ips, ruguard rules,
// WARP pools, starter strategies, and SNI candidates) — never executable
// scripts or Lua. Signatures use a dedicated Ed25519 key separate from the
// binary release signing key, with domain-separated messages.
package rulesbundle
