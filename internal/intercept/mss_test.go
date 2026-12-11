package intercept

import (
	"net/netip"
	"testing"
	"time"
)

func TestMSSTableNegotiatedAndOptionsOverhead(t *testing.T) {
	now := time.Now()
	tbl := NewMSSTable(func() time.Time { return now })
	remote := netip.MustParseAddrPort("142.250.74.14:443")

	// Fallback when unobserved
	if got := tbl.EffectiveSegmentLimit(remote, 50000, 20, safeSegment); got != safeSegment {
		t.Fatalf("unobserved=%d want %d", got, safeSegment)
	}

	// Outbound SYN advertises 1460, inbound SYN-ACK advertises 1220 (WireGuard/IPv6 path)
	tbl.ObserveOutboundSYN(remote, 50000, 1460)
	tbl.ObserveInboundSYNACK(remote, 50000, 1220)

	if got := tbl.EffectiveSegmentLimit(remote, 50000, 20, safeSegment); got != 1220 {
		t.Fatalf("plain header=%d want 1220", got)
	}
	// With 12-byte TCP timestamp option (tcpHeaderLen = 32), subtract 12 bytes
	if got := tbl.EffectiveSegmentLimit(remote, 50000, 32, safeSegment); got != 1208 {
		t.Fatalf("with options=%d want 1208", got)
	}

	// New ephemeral port to same remote IP inherits host-level remote MSS
	if got := tbl.EffectiveSegmentLimit(remote, 50001, 20, safeSegment); got != 1220 {
		t.Fatalf("host fallback=%d want 1220", got)
	}

	// Clamping tiny MSS to safe minimum
	tbl.ObserveInboundSYNACK(remote, 50002, 128)
	if got := tbl.EffectiveSegmentLimit(remote, 50002, 20, safeSegment); got != minEffectiveSegment {
		t.Fatalf("tiny clamped=%d want %d", got, minEffectiveSegment)
	}

	// Expiry returns to fallback
	now = now.Add(mssEntryTTL + time.Second)
	if got := tbl.EffectiveSegmentLimit(remote, 50000, 20, safeSegment); got != safeSegment {
		t.Fatalf("expired=%d want %d", got, safeSegment)
	}
}
