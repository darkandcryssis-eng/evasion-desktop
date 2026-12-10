package dnsshield

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestTransportOrderAndBootstrap(t *testing.T) {
	var mu sync.Mutex
	var attempts []string
	record := func(route string) DialFunc {
		return func(_ context.Context, _, address string) (net.Conn, error) {
			mu.Lock()
			attempts = append(attempts, route+" "+address)
			mu.Unlock()
			return nil, errors.New("dial unavailable")
		}
	}
	r := New(record("direct"), record("tunnel"))
	if _, err := r.LookupNetIP(t.Context(), "ip4", "example.com"); err == nil {
		t.Fatal("lookup succeeded without a transport")
	}
	var want []string
	for _, port := range []string{"443", "853"} {
		for _, stage := range []string{"direct 1.1.1.1:", "direct 8.8.8.8:", "tunnel 1.1.1.1:", "tunnel 8.8.8.8:",
			"direct 1.1.1.1:", "direct 8.8.8.8:", "direct [2606:4700:4700::1111]:", "direct [2001:4860:4860::8888]:"} {
			want = append(want, stage+port)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(attempts, want) {
		t.Fatalf("transport order = %v, want %v", attempts, want)
	}
}

func reply(query []byte, edit func(*dnsmessage.Message)) ([]byte, error) {
	var m dnsmessage.Message
	if err := m.Unpack(query); err != nil {
		return nil, err
	}
	m.Response = true
	edit(&m)
	return m.Pack()
}

func TestResolverFallbackValidationAndCache(t *testing.T) {
	tries := 0
	r := &Resolver{cache: make(map[dnsmessage.Question]cached), exchanges: []exchangeFunc{
		func(context.Context, []byte) ([]byte, error) {
			tries++
			return nil, errors.New("DoH unavailable")
		},
		func(_ context.Context, q []byte) ([]byte, error) {
			tries++
			return reply(q, func(m *dnsmessage.Message) { m.ID++ })
		},
		func(_ context.Context, q []byte) ([]byte, error) {
			tries++
			return reply(q, func(m *dnsmessage.Message) {
				m.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}},
				}}
			})
		},
	}}
	for _, host := range []string{"example.com", "EXAMPLE.COM."} {
		addrs, err := r.LookupNetIP(t.Context(), "ip4", host)
		if err != nil || len(addrs) != 1 || addrs[0] != netip.MustParseAddr("192.0.2.1") {
			t.Fatalf("LookupNetIP(%q) = %v, %v", host, addrs, err)
		}
	}
	if tries != 3 {
		t.Fatalf("exchanges = %d, want 3", tries)
	}
}

func TestDialDistinguishesDNSAndDestinationErrors(t *testing.T) {
	refused := errors.New("destination refused")
	r := &Resolver{exchanges: []exchangeFunc{func(_ context.Context, q []byte) ([]byte, error) {
		return reply(q, func(m *dnsmessage.Message) { m.RCode = dnsmessage.RCodeNameError })
	}}}
	dial := r.Dial(func(context.Context, string, string) (net.Conn, error) { return nil, refused })
	if _, err := dial(t.Context(), "tcp4", "unknown.example:443"); err == nil {
		t.Fatal("expected DNS error")
	} else if dns, ok := errors.AsType[*net.DNSError](err); !ok || !dns.IsNotFound {
		t.Fatalf("got %v, want DNS not-found", err)
	}
	if _, err := dial(t.Context(), "tcp", "192.0.2.1:443"); !errors.Is(err, refused) {
		t.Fatalf("got %v, want destination error", err)
	}
}
