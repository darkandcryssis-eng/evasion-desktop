package rulesbundle

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"
	"unicode"
)

//go:embed bootstrap/rules-bundle.json
var bootstrapFS embed.FS

const (
	// SchemaVersion is the only supported schema version for rules-bundle.json.
	SchemaVersion = 1
	// MaxBundleSize bounds downloaded and on-disk bundles (2 MiB).
	MaxBundleSize = 2 << 20
	// MaxTTLSeconds caps bundle TTL at 365 days.
	MaxTTLSeconds = 365 * 24 * 60 * 60
	// MaxClockSkewFuture rejects bundles issued far in the future.
	MaxClockSkewFuture = 10 * time.Minute
)

// Bundle is the declarative, data-only hot-update payload.
// No scripts, Lua, or executable expressions are permitted.
type Bundle struct {
	SchemaVersion     int                 `json:"schema_version"`
	Version           int                 `json:"version"`
	IssuedAt          string              `json:"issued_at"`
	TTLSeconds        int64               `json:"ttl_seconds"`
	ExpiresAt         string              `json:"expires_at,omitempty"`
	Groups            map[string][]string `json:"groups,omitempty"`
	SafeIPs           []SafeIPEntry       `json:"safe_ips,omitempty"`
	RuGuard           RuGuardRules        `json:"ruguard,omitempty"`
	WARPPools         WARPPools           `json:"warp_pools,omitempty"`
	StarterStrategies []StarterStrategy   `json:"starter_strategies,omitempty"`
	SNICandidates     SNICandidates       `json:"sni_candidates,omitempty"`

	issuedTime  time.Time
	expiresTime time.Time
}

// SafeIPEntry maps a set of domains to verified fallback IP addresses.
type SafeIPEntry struct {
	Domains []string `json:"domains"`
	SafeIPs []string `json:"safe_ips"`
}

// RuGuardRules holds Russian domain zones and service domains that must never
// be intercepted or desynced.
type RuGuardRules struct {
	Zones    []string `json:"zones,omitempty"`
	Services []string `json:"services,omitempty"`
}

// WARPPools holds Cloudflare WARP endpoint IPs, CIDR prefixes, and UDP ports.
type WARPPools struct {
	Hosts         []string `json:"hosts,omitempty"`
	Prefixes      []string `json:"prefixes,omitempty"`
	Ports         []int    `json:"ports,omitempty"`
	TelegramPorts []int    `json:"telegram_ports,omitempty"`
}

// StarterStrategy is a named declarative strategy JSON validated against
// internal/strategy limits.
type StarterStrategy struct {
	Name     string          `json:"name"`
	Strategy json.RawMessage `json:"strategy"`
}

// SNICandidates holds benign SNI hostnames used for fake TLS decoys and
// Telegram domain fronting.
type SNICandidates struct {
	FakeTLS          []string `json:"fake_tls,omitempty"`
	TelegramFronting []string `json:"telegram_fronting,omitempty"`
}

// IssuedTime returns the parsed issued_at timestamp.
func (b *Bundle) IssuedTime() time.Time { return b.issuedTime }

// EffectiveExpiresAt returns the bundle's expiration time (the earlier of
// expires_at and issued_at + ttl_seconds).
func (b *Bundle) EffectiveExpiresAt() time.Time { return b.expiresTime }

// IsExpired reports whether the bundle TTL has elapsed at now.
func (b *Bundle) IsExpired(now time.Time) bool {
	if b == nil || b.expiresTime.IsZero() {
		return true
	}
	return now.After(b.expiresTime)
}

// ValidateFreshness checks that a candidate remote bundle is neither expired
// nor issued unreasonably far in the future.
func (b *Bundle) ValidateFreshness(now time.Time) error {
	if b == nil {
		return errors.New("rulesbundle: nil bundle")
	}
	if b.issuedTime.After(now.Add(MaxClockSkewFuture)) {
		return fmt.Errorf("rulesbundle: issued_at %s is in the future", b.IssuedAt)
	}
	if b.IsExpired(now) {
		return fmt.Errorf("rulesbundle: bundle v%d expired at %s", b.Version, b.expiresTime.Format(time.RFC3339))
	}
	return nil
}

// DefaultBootstrapRaw returns the raw embedded bootstrap rules-bundle.json bytes.
func DefaultBootstrapRaw() ([]byte, error) {
	return bootstrapFS.ReadFile("bootstrap/rules-bundle.json")
}

// DefaultBootstrap parses and validates the embedded bootstrap bundle.
func DefaultBootstrap() (*Bundle, error) {
	raw, err := DefaultBootstrapRaw()
	if err != nil {
		return nil, fmt.Errorf("rulesbundle: read embedded bootstrap: %w", err)
	}
	return ParseAndValidate(raw)
}

// ParseAndValidate strictly decodes and validates a data-only rules-bundle.json.
// Unknown fields, trailing JSON tokens, oversized inputs, and invalid data
// entries are rejected.
func ParseAndValidate(raw []byte) (*Bundle, error) {
	if len(raw) == 0 {
		return nil, errors.New("rulesbundle: empty bundle")
	}
	if len(raw) > MaxBundleSize {
		return nil, fmt.Errorf("rulesbundle: bundle size %d exceeds limit %d", len(raw), MaxBundleSize)
	}

	var b Bundle
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("rulesbundle: decode json: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("rulesbundle: trailing data after JSON object")
	}

	if err := b.validate(); err != nil {
		return nil, err
	}
	return &b, nil
}

func (b *Bundle) validate() error {
	if b.SchemaVersion != SchemaVersion {
		return fmt.Errorf("rulesbundle: unsupported schema_version %d (want %d)", b.SchemaVersion, SchemaVersion)
	}
	if b.Version < 1 {
		return fmt.Errorf("rulesbundle: version must be >= 1, got %d", b.Version)
	}
	issued, err := time.Parse(time.RFC3339, strings.TrimSpace(b.IssuedAt))
	if err != nil {
		return fmt.Errorf("rulesbundle: invalid issued_at %q: %w", b.IssuedAt, err)
	}
	if b.TTLSeconds <= 0 || b.TTLSeconds > MaxTTLSeconds {
		return fmt.Errorf("rulesbundle: ttl_seconds %d out of range (1..%d)", b.TTLSeconds, MaxTTLSeconds)
	}
	ttlExp := issued.Add(time.Duration(b.TTLSeconds) * time.Second)
	exp := ttlExp
	if strings.TrimSpace(b.ExpiresAt) != "" {
		parsedExp, err := time.Parse(time.RFC3339, strings.TrimSpace(b.ExpiresAt))
		if err != nil {
			return fmt.Errorf("rulesbundle: invalid expires_at %q: %w", b.ExpiresAt, err)
		}
		if !parsedExp.After(issued) {
			return errors.New("rulesbundle: expires_at must be after issued_at")
		}
		if parsedExp.Before(exp) {
			exp = parsedExp
		}
	}
	b.issuedTime = issued
	b.expiresTime = exp

	for name, domains := range b.Groups {
		if !validIdentifier(name) {
			return fmt.Errorf("rulesbundle: invalid group name %q", name)
		}
		if len(domains) == 0 {
			return fmt.Errorf("rulesbundle: group %q has no domains", name)
		}
		for i, d := range domains {
			if !validHostname(d) {
				return fmt.Errorf("rulesbundle: groups.%s[%d]: invalid domain %q", name, i, d)
			}
		}
	}

	for i, entry := range b.SafeIPs {
		if len(entry.Domains) == 0 {
			return fmt.Errorf("rulesbundle: safe_ips[%d]: empty domains", i)
		}
		if len(entry.SafeIPs) == 0 {
			return fmt.Errorf("rulesbundle: safe_ips[%d]: empty safe_ips", i)
		}
		for j, d := range entry.Domains {
			if !validHostname(d) {
				return fmt.Errorf("rulesbundle: safe_ips[%d].domains[%d]: invalid domain %q", i, j, d)
			}
		}
		for j, ipStr := range entry.SafeIPs {
			ip, err := netip.ParseAddr(strings.TrimSpace(ipStr))
			if err != nil || ip.IsUnspecified() || ip.IsLoopback() {
				return fmt.Errorf("rulesbundle: safe_ips[%d].safe_ips[%d]: invalid IP %q", i, j, ipStr)
			}
		}
	}

	for i, zone := range b.RuGuard.Zones {
		if !validRuZone(zone) {
			return fmt.Errorf("rulesbundle: ruguard.zones[%d]: invalid zone %q", i, zone)
		}
	}
	for i, svc := range b.RuGuard.Services {
		if !validHostname(svc) {
			return fmt.Errorf("rulesbundle: ruguard.services[%d]: invalid domain %q", i, svc)
		}
	}

	for i, h := range b.WARPPools.Hosts {
		ip, err := netip.ParseAddr(strings.TrimSpace(h))
		if err != nil || ip.IsUnspecified() || ip.IsLoopback() {
			return fmt.Errorf("rulesbundle: warp_pools.hosts[%d]: invalid IP %q", i, h)
		}
	}
	for i, p := range b.WARPPools.Prefixes {
		if _, err := netip.ParsePrefix(strings.TrimSpace(p)); err != nil {
			return fmt.Errorf("rulesbundle: warp_pools.prefixes[%d]: invalid CIDR %q", i, p)
		}
	}
	for i, port := range b.WARPPools.Ports {
		if port < 1 || port > 65535 {
			return fmt.Errorf("rulesbundle: warp_pools.ports[%d]: invalid port %d", i, port)
		}
	}
	for i, port := range b.WARPPools.TelegramPorts {
		if port < 1 || port > 65535 {
			return fmt.Errorf("rulesbundle: warp_pools.telegram_ports[%d]: invalid port %d", i, port)
		}
	}

	seenStrat := make(map[string]struct{}, len(b.StarterStrategies))
	for i, s := range b.StarterStrategies {
		if !validIdentifier(s.Name) {
			return fmt.Errorf("rulesbundle: starter_strategies[%d]: invalid name %q", i, s.Name)
		}
		if _, dup := seenStrat[s.Name]; dup {
			return fmt.Errorf("rulesbundle: starter_strategies[%d]: duplicate name %q", i, s.Name)
		}
		seenStrat[s.Name] = struct{}{}
		if err := validateStarterStrategyJSON(s.Strategy); err != nil {
			return fmt.Errorf("rulesbundle: starter_strategies[%d] (%s): %w", i, s.Name, err)
		}
	}

	for i, sni := range b.SNICandidates.FakeTLS {
		if !validHostname(sni) {
			return fmt.Errorf("rulesbundle: sni_candidates.fake_tls[%d]: invalid SNI %q", i, sni)
		}
	}
	for i, sni := range b.SNICandidates.TelegramFronting {
		if !validHostname(sni) {
			return fmt.Errorf("rulesbundle: sni_candidates.telegram_fronting[%d]: invalid SNI %q", i, sni)
		}
	}

	return nil
}

func validIdentifier(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' && r != '-' {
			return false
		}
	}
	return true
}

func validHostname(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) < 3 || len(s) > 253 || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if r != '-' && (r < 'a' || r > 'z') && (r < '0' || r > '9') {
				return false
			}
		}
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 {
		return false
	}
	return true
}

func validRuZone(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) < 3 || len(s) > 64 || !strings.HasPrefix(s, ".") {
		return false
	}
	label := s[1:]
	if strings.Contains(label, ".") || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, r := range label {
		if r != '-' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

type starterStrategyEnvelope struct {
	Rules []starterRuleEnvelope `json:"rules"`
}

type starterRuleEnvelope struct {
	Direction string                `json:"direction"`
	Trigger   starterTrigger        `json:"trigger"`
	Action    starterActionEnvelope `json:"action"`
}

type starterTrigger struct {
	Match string `json:"match"`
	N     int    `json:"n,omitempty"`
	Field string `json:"field,omitempty"`
	Op    string `json:"op,omitempty"`
	Value any    `json:"value,omitempty"`
}

type starterActionEnvelope struct {
	Kind   string                 `json:"kind"`
	Params map[string]any         `json:"params,omitempty"`
	Left   *starterActionEnvelope `json:"left,omitempty"`
	Right  *starterActionEnvelope `json:"right,omitempty"`
}

var allowedTriggerMatches = map[string]bool{
	"always":       true,
	"client_hello": true,
	"nth_packet":   true,
	"field":        true,
}

var allowedActionKinds = map[string]bool{
	"send":        true,
	"drop":        true,
	"duplicate":   true,
	"tamper":      true,
	"fragment":    true,
	"tcp_overlap": true,
	"md5sig":      true,
	"ipv6_ext":    true,
}

func validateStarterAction(a *starterActionEnvelope, depth int) error {
	if a == nil {
		return nil
	}
	if depth > 16 {
		return errors.New("action tree too deep")
	}
	if !allowedActionKinds[a.Kind] {
		return fmt.Errorf("unknown action kind %q", a.Kind)
	}
	if err := validateStarterAction(a.Left, depth+1); err != nil {
		return err
	}
	return validateStarterAction(a.Right, depth+1)
}

func validateStarterStrategyJSON(raw json.RawMessage) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return errors.New("empty strategy")
	}
	var env starterStrategyEnvelope
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return fmt.Errorf("invalid strategy JSON: %w", err)
	}
	if len(env.Rules) == 0 {
		return errors.New("strategy has no rules")
	}
	for i, r := range env.Rules {
		if r.Direction != "outbound" && r.Direction != "inbound" {
			return fmt.Errorf("rule[%d]: invalid direction %q", i, r.Direction)
		}
		if !allowedTriggerMatches[r.Trigger.Match] {
			return fmt.Errorf("rule[%d]: unknown trigger match %q", i, r.Trigger.Match)
		}
		if err := validateStarterAction(&r.Action, 0); err != nil {
			return fmt.Errorf("rule[%d]: %w", i, err)
		}
	}
	return nil
}
