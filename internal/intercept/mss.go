package intercept

import (
	"net/netip"
	"sync"
	"time"
)

const (
	// minEffectiveSegment prevents malformed tiny MSS options from fragmenting
	// a ClientHello into dozens of tiny packets.
	minEffectiveSegment = 512
	// maxEffectiveSegment caps effective segment payload to standard Ethernet IPv4 MSS.
	maxEffectiveSegment = 1460
	mssMaxFlows         = 4096
	mssMaxHosts         = 2048
	mssEntryTTL         = 5 * time.Minute
)

type mssFlowEntry struct {
	localMSS  uint16
	remoteMSS uint16
	at        time.Time
}

type mssHostEntry struct {
	mss uint16
	at  time.Time
}

// MSSTable tracks observed per-flow and per-host TCP MSS values from outbound
// SYN and inbound SYN-ACK packets so re-segmented ClientHello and fake packets
// stay within the actual path PMTU (PPPoE, WireGuard/WARP, IPv6, cellular).
type MSSTable struct {
	mu    sync.Mutex
	flows map[desyncKey]mssFlowEntry
	hosts map[netip.Addr]mssHostEntry
	now   func() time.Time
	last  time.Time
}

// NewMSSTable creates a bounded MSS observation cache.
func NewMSSTable(now func() time.Time) *MSSTable {
	if now == nil {
		now = time.Now
	}
	return &MSSTable{
		flows: make(map[desyncKey]mssFlowEntry, 256),
		hosts: make(map[netip.Addr]mssHostEntry, 256),
		now:   now,
	}
}

// ObserveOutboundSYN records the local stack's advertised MSS on an outbound SYN.
func (t *MSSTable) ObserveOutboundSYN(remote netip.AddrPort, localPort uint16, mss uint16) {
	if t == nil || !remote.IsValid() || mss == 0 {
		return
	}
	key := desyncKey{remote: netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port()), localPort: localPort}
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(now)
	if _, exists := t.flows[key]; !exists && len(t.flows) >= mssMaxFlows {
		t.evictOldestFlowLocked()
	}
	entry := t.flows[key]
	entry.localMSS = mss
	entry.at = now
	t.flows[key] = entry
}

// ObserveInboundSYNACK records the remote peer's advertised MSS on an inbound SYN-ACK.
func (t *MSSTable) ObserveInboundSYNACK(remote netip.AddrPort, localPort uint16, mss uint16) {
	if t == nil || !remote.IsValid() || mss == 0 {
		return
	}
	addr := remote.Addr().Unmap()
	key := desyncKey{remote: netip.AddrPortFrom(addr, remote.Port()), localPort: localPort}
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(now)
	if _, exists := t.flows[key]; !exists && len(t.flows) >= mssMaxFlows {
		t.evictOldestFlowLocked()
	}
	entry := t.flows[key]
	entry.remoteMSS = mss
	entry.at = now
	t.flows[key] = entry

	if _, exists := t.hosts[addr]; !exists && len(t.hosts) >= mssMaxHosts {
		t.evictOldestHostLocked()
	}
	t.hosts[addr] = mssHostEntry{mss: mss, at: now}
}

// EffectiveSegmentLimit returns the safe TCP payload limit for the flow,
// subtracting TCP option bytes (tcpHeaderLen - 20) from the negotiated MSS.
// Falls back to fallback when no fresh MSS has been observed.
func (t *MSSTable) EffectiveSegmentLimit(remote netip.AddrPort, localPort uint16, tcpHeaderLen int, fallback int) int {
	if t == nil || !remote.IsValid() {
		return fallback
	}
	addr := remote.Addr().Unmap()
	key := desyncKey{remote: netip.AddrPortFrom(addr, remote.Port()), localPort: localPort}
	now := t.now()

	t.mu.Lock()
	var mss uint16
	if entry, ok := t.flows[key]; ok && now.Sub(entry.at) <= mssEntryTTL {
		switch {
		case entry.localMSS > 0 && entry.remoteMSS > 0:
			mss = min(entry.localMSS, entry.remoteMSS)
		case entry.remoteMSS > 0:
			mss = entry.remoteMSS
		case entry.localMSS > 0:
			mss = entry.localMSS
		}
	}
	if mss == 0 {
		if h, ok := t.hosts[addr]; ok && now.Sub(h.at) <= mssEntryTTL {
			mss = h.mss
		}
	}
	t.mu.Unlock()

	if mss == 0 {
		return fallback
	}
	limit := int(mss)
	if tcpHeaderLen > 20 {
		limit -= tcpHeaderLen - 20
	}
	if limit < minEffectiveSegment {
		limit = minEffectiveSegment
	}
	if limit > maxEffectiveSegment {
		limit = maxEffectiveSegment
	}
	return limit
}

func (t *MSSTable) pruneLocked(now time.Time) {
	if !t.last.IsZero() && now.Sub(t.last) < 30*time.Second {
		return
	}
	t.last = now
	for k, v := range t.flows {
		if now.Sub(v.at) > mssEntryTTL {
			delete(t.flows, k)
		}
	}
	for k, v := range t.hosts {
		if now.Sub(v.at) > mssEntryTTL {
			delete(t.hosts, k)
		}
	}
}

func (t *MSSTable) evictOldestFlowLocked() {
	var oldestKey desyncKey
	var oldestAt time.Time
	first := true
	for k, v := range t.flows {
		if first || v.at.Before(oldestAt) {
			oldestKey, oldestAt, first = k, v.at, false
		}
	}
	if !first {
		delete(t.flows, oldestKey)
	}
}

func (t *MSSTable) evictOldestHostLocked() {
	var oldestKey netip.Addr
	var oldestAt time.Time
	first := true
	for k, v := range t.hosts {
		if first || v.at.Before(oldestAt) {
			oldestKey, oldestAt, first = k, v.at, false
		}
	}
	if !first {
		delete(t.hosts, oldestKey)
	}
}
