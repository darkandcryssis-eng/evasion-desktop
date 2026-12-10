package main

import (
	"net/netip"
	"slices"
	"testing"
)

func TestTelegramWARPFirstAttemptReachesPort4500(t *testing.T) {
	const saved = "162.159.192.1:2408"
	endpoints := telegramWARPDiscoveryEndpoints(saved, nil, false)
	// Allow one try for the saved endpoint and one to reconnect after discovery.
	batches := int((telegramCallWARPFirstAttempt-warpDiscoverySettle)/telegramCallWARPPortWait) - 1
	window := endpoints[1 : 1+min(len(endpoints)-1, batches*telegramCallWARPBatch)]
	if !slices.Contains(window, "188.114.99.1:4500") {
		t.Fatalf("port 4500 falls outside the first attempt: %v", window)
	}
}

func TestWARPScanIncludesSampledIPv4AndIPv6(t *testing.T) {
	const saved = "162.159.192.88:2408"
	endpoints := warpScanEndpoints(saved, []string{"162.159.192.1"}, []int{2408, 500}, nil)
	if endpoints[0] != saved {
		t.Fatalf("first endpoint = %s", endpoints[0])
	}
	seen := map[string]bool{}
	hasV4, hasV6 := false, false
	for _, endpoint := range endpoints[1:] {
		if seen[endpoint] || endpoint == saved {
			t.Fatalf("duplicate endpoint %s", endpoint)
		}
		seen[endpoint] = true
		ip := netip.MustParseAddrPort(endpoint).Addr()
		if ip.Is6() {
			hasV6 = true
		} else if ip.As4()[3] > 1 && ip.As4()[3] < 255 {
			hasV4 = true
		}
	}
	if !hasV4 || !hasV6 {
		t.Fatalf("missing sampled address family: %+v", endpoints)
	}
}
