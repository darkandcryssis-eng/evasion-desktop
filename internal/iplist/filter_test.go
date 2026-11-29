package iplist

import (
	"fmt"
	"math/rand"
	"net/netip"
	"strings"
	"testing"
)

func TestDestinationFilterSmallList(t *testing.T) {
	set, err := Parse("50.19.208.10/32\n3.233.193.180\n203.0.113.0/24\n203.0.114.0/24\n2001:db8::/32")
	if err != nil {
		t.Fatal(err)
	}
	got := set.DestinationFilter()
	for _, want := range []string{
		"ip.DstAddr == 3.233.193.180",
		"ip.DstAddr == 50.19.208.10",
		// Две соседние /24 — один диапазон.
		"(ip.DstAddr >= 203.0.113.0 and ip.DstAddr <= 203.0.114.255)",
		"(ipv6.DstAddr >= 2001:db8:: and ipv6.DstAddr <= 2001:db8:ffff:ffff:ffff:ffff:ffff:ffff)",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("filter %q lacks %q", got, want)
		}
	}
	if (&Set{}).DestinationFilter() != "" {
		t.Fatal("empty set must give empty filter")
	}
}

func TestDestinationFilterLargeListCoversEverything(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	var b strings.Builder
	var addrs []netip.Addr
	for i := 0; i < 500; i++ {
		a := netip.AddrFrom4([4]byte{byte(1 + rng.Intn(9)), byte(rng.Intn(256)), byte(rng.Intn(256)), byte(rng.Intn(256))})
		addrs = append(addrs, a)
		fmt.Fprintln(&b, a)
	}
	set, err := Parse(b.String())
	if err != nil {
		t.Fatal(err)
	}
	rs := ranges(set.Prefixes(), maxFilterRanges4)
	if len(rs) > maxFilterRanges4 {
		t.Fatalf("ranges %d > %d", len(rs), maxFilterRanges4)
	}
	for _, a := range addrs {
		v := toU128(a)
		ok := false
		for _, r := range rs {
			if !v.less(r.lo) && !r.hi.less(v) {
				ok = true
				break
			}
		}
		if !ok {
			t.Fatalf("%s not covered", a)
		}
	}
	if n := strings.Count(set.DestinationFilter(), "ip.DstAddr"); n > 2*maxFilterRanges4 {
		t.Fatalf("too many comparisons: %d", n)
	}
}
