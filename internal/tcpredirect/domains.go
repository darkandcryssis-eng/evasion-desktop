package tcpredirect

import (
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	minIPTTL    = 2 * time.Minute
	maxIPTTL    = 30 * time.Minute
	defaultTTL  = 10 * time.Minute
	maxTrackedI = 8192
)

type ipRecord struct {
	hosts map[string]time.Time
	last  time.Time
}

// DomainTable tracks active reserve domains and maps observed IPv4/IPv6
// addresses (from DNS responses, TLS ClientHello observations, and proactive
// dnsshield lookups) to hostnames so only candidate reserve IPs enter gVisor.
type DomainTable struct {
	active atomic.Bool

	mu      sync.RWMutex
	domains []string
	byIP    map[netip.Addr]*ipRecord
	now     func() time.Time
	lastGC  time.Time
}

// NewDomainTable creates a bounded domain-to-IP correlation table.
func NewDomainTable(now func() time.Time) *DomainTable {
	if now == nil {
		now = time.Now
	}
	return &DomainTable{
		byIP: make(map[netip.Addr]*ipRecord, 256),
		now:  now,
	}
}

// SetDomains replaces the active reserve domain list (normalized lowercase,
// without trailing dot). Passing an empty slice disables transparent redirect
// immediately without clearing learned IP->host mappings.
func (t *DomainTable) SetDomains(domains []string) {
	clean := make([]string, 0, len(domains))
	seen := make(map[string]struct{}, len(domains))
	for _, d := range domains {
		d = normalizeHost(d)
		if d == "" {
			continue
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		clean = append(clean, d)
	}
	t.mu.Lock()
	t.domains = clean
	t.active.Store(len(clean) > 0)
	t.mu.Unlock()
}

// Active reports whether at least one reserve domain is currently enabled.
func (t *DomainTable) Active() bool {
	return t != nil && t.active.Load()
}

// Domains returns a copy of currently active reserve domains.
func (t *DomainTable) Domains() []string {
	if t == nil {
		return nil
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return append([]string(nil), t.domains...)
}

// MatchesDomain reports whether host equals or is a subdomain of an active
// reserve domain.
func (t *DomainTable) MatchesDomain(host string) bool {
	if t == nil || !t.active.Load() {
		return false
	}
	host = normalizeHost(host)
	if host == "" {
		return false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return matchesAny(host, t.domains)
}

// Observe records that host resolved to or was reached at ip. Observations are
// retained even if host is not currently active so activating a reserve domain
// immediately covers already-resolved IPs.
func (t *DomainTable) Observe(host string, ip netip.Addr, ttl time.Duration) {
	if t == nil || !ip.IsValid() {
		return
	}
	host = normalizeHost(host)
	ip = ip.Unmap()
	if host == "" || !isPublicIP(ip) {
		return
	}
	if ttl <= 0 {
		ttl = defaultTTL
	}
	if ttl < minIPTTL {
		ttl = minIPTTL
	}
	if ttl > maxIPTTL {
		ttl = maxIPTTL
	}
	now := t.now()
	exp := now.Add(ttl)

	t.mu.Lock()
	defer t.mu.Unlock()
	t.gcLocked(now)
	rec := t.byIP[ip]
	if rec == nil {
		if len(t.byIP) >= maxTrackedI {
			t.evictOldestLocked()
		}
		rec = &ipRecord{hosts: make(map[string]time.Time, 2)}
		t.byIP[ip] = rec
	}
	if cur, ok := rec.hosts[host]; !ok || exp.After(cur) {
		rec.hosts[host] = exp
	}
	rec.last = now
}

// ObserveDNSResponse parses a raw DNS response payload and records every A and
// AAAA answer against both the original question name and the answer owner name
// (handling CNAME chains transparently).
func (t *DomainTable) ObserveDNSResponse(dnsPayload []byte) int {
	if t == nil || len(dnsPayload) < 12 {
		return 0
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(dnsPayload)
	if err != nil || !hdr.Response || hdr.RCode != dnsmessage.RCodeSuccess {
		return 0
	}
	var qnames []string
	for {
		q, err := p.Question()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil {
			return 0
		}
		if name := normalizeHost(q.Name.String()); name != "" {
			qnames = append(qnames, name)
		}
	}
	added := 0
	for {
		ah, err := p.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil {
			break
		}
		ttl := time.Duration(ah.TTL) * time.Second
		owner := normalizeHost(ah.Name.String())
		switch ah.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return added
			}
			ip := netip.AddrFrom4(r.A)
			t.recordAnswer(qnames, owner, ip, ttl)
			added++
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return added
			}
			ip := netip.AddrFrom16(r.AAAA).Unmap()
			t.recordAnswer(qnames, owner, ip, ttl)
			added++
		default:
			if err := p.SkipAnswer(); err != nil {
				return added
			}
		}
	}
	return added
}

func (t *DomainTable) recordAnswer(qnames []string, owner string, ip netip.Addr, ttl time.Duration) {
	if owner != "" {
		t.Observe(owner, ip, ttl)
	}
	for _, q := range qnames {
		if q != "" && q != owner {
			t.Observe(q, ip, ttl)
		}
	}
}

// CandidateIP reports whether ip has a fresh association with any currently
// active reserve domain. Fast path returns false with a single atomic load
// when no reserve domains are active.
func (t *DomainTable) CandidateIP(ip netip.Addr) bool {
	if t == nil || !t.active.Load() || !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	now := t.now()
	t.mu.RLock()
	defer t.mu.RUnlock()
	rec := t.byIP[ip]
	if rec == nil || len(t.domains) == 0 {
		return false
	}
	for host, exp := range rec.hosts {
		if now.Before(exp) && matchesAny(host, t.domains) {
			return true
		}
	}
	return false
}

// HostForIP returns a fresh active reserve hostname associated with ip, or ""
// if none exists.
func (t *DomainTable) HostForIP(ip netip.Addr) string {
	if t == nil || !t.active.Load() || !ip.IsValid() {
		return ""
	}
	ip = ip.Unmap()
	now := t.now()
	t.mu.RLock()
	defer t.mu.RUnlock()
	rec := t.byIP[ip]
	if rec == nil || len(t.domains) == 0 {
		return ""
	}
	var bestHost string
	var bestExp time.Time
	for host, exp := range rec.hosts {
		if now.Before(exp) && matchesAny(host, t.domains) && (bestHost == "" || exp.After(bestExp)) {
			bestHost = host
			bestExp = exp
		}
	}
	return bestHost
}

func (t *DomainTable) gcLocked(now time.Time) {
	if !t.lastGC.IsZero() && now.Sub(t.lastGC) < 30*time.Second {
		return
	}
	t.lastGC = now
	for ip, rec := range t.byIP {
		for host, exp := range rec.hosts {
			if !now.Before(exp) {
				delete(rec.hosts, host)
			}
		}
		if len(rec.hosts) == 0 {
			delete(t.byIP, ip)
		}
	}
}

func (t *DomainTable) evictOldestLocked() {
	var oldestIP netip.Addr
	var oldestAt time.Time
	first := true
	for ip, rec := range t.byIP {
		if first || rec.last.Before(oldestAt) {
			oldestIP, oldestAt, first = ip, rec.last, false
		}
	}
	if !first {
		delete(t.byIP, oldestIP)
	}
}

func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(h, ".")))
	if h == "" || len(h) > 253 {
		return ""
	}
	return h
}

func matchesAny(host string, domains []string) bool {
	for _, d := range domains {
		if host == d || (len(host) > len(d) && host[len(host)-len(d)-1] == '.' && strings.HasSuffix(host, d)) {
			return true
		}
	}
	return false
}

// isPublicIP returns true only for globally routable IPv4/IPv6 addresses,
// excluding loopback, link-local, RFC1918, ULA, and multicast ranges.
func isPublicIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if ip.Is4() {
		a := ip.As4()
		// Exclude 0.0.0.0/8, 100.64.0.0/10 (CGNAT), 240.0.0.0/4.
		if a[0] == 0 || (a[0] == 100 && a[1] >= 64 && a[1] <= 127) || a[0] >= 240 {
			return false
		}
	}
	return true
}
