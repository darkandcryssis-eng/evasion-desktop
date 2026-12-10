// Package dnsshield resolves application destinations over authenticated DNS.
package dnsshield

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type DialFunc func(context.Context, string, string) (net.Conn, error)

const attemptTimeout = 900 * time.Millisecond

type exchangeFunc func(context.Context, []byte) ([]byte, error)

type Resolver struct {
	exchanges []exchangeFunc
	mu        sync.Mutex
	cache     map[dnsmessage.Question]cached
}

type cached struct {
	addrs []netip.Addr
	until time.Time
}

var Default = New(nil, DialReserve)

// New orders attempts so a silently dropping network reaches the tunnel
// within a few attempt timeouts: desynced DoH, tunneled DoH, plain DoH,
// IPv6 DoH (DNS64/IPv6-only networks), then the same order for DoT.
// All dialers receive only preconfigured resolver IP addresses.
func New(direct, tunnel DialFunc) *Resolver {
	if direct == nil {
		direct = (&net.Dialer{}).DialContext
	}
	type endpoint struct{ ip, name string }
	v4 := []endpoint{{"1.1.1.1", "cloudflare-dns.com"}, {"8.8.8.8", "dns.google"}}
	v6 := []endpoint{{"2606:4700:4700::1111", "cloudflare-dns.com"}, {"2001:4860:4860::8888", "dns.google"}}
	split := SplitDial(direct)
	r := &Resolver{cache: make(map[dnsmessage.Question]cached)}
	for _, proto := range []func(string, string, DialFunc) exchangeFunc{doh, dot} {
		stages := []struct {
			dial DialFunc
			eps  []endpoint
		}{{split, v4}, {tunnel, v4}, {direct, v4}, {split, v6}}
		for _, st := range stages {
			if st.dial == nil {
				continue
			}
			for _, e := range st.eps {
				r.exchanges = append(r.exchanges, proto(e.ip, e.name, st.dial))
			}
		}
	}
	return r
}

func doh(ip, name string, dial DialFunc) exchangeFunc {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, attemptTimeout)
			defer cancel()
			return dial(ctx, network, net.JoinHostPort(ip, "443"))
		},
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, ServerName: name},
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     30 * time.Second,
	}
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return func(ctx context.Context, query []byte) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+name+"/dns-query", bytes.NewReader(query))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		typ, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if resp.StatusCode != http.StatusOK || typ != "application/dns-message" {
			return nil, fmt.Errorf("DoH: unexpected HTTP response (%d, %q)", resp.StatusCode, typ)
		}
		return io.ReadAll(io.LimitReader(resp.Body, 65536))
	}
}

func dot(ip, name string, dial DialFunc) exchangeFunc {
	return func(ctx context.Context, query []byte) ([]byte, error) {
		raw, err := dial(ctx, "tcp", net.JoinHostPort(ip, "853"))
		if err != nil {
			return nil, err
		}
		defer raw.Close()
		stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
		defer stop()
		c := tls.Client(raw, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: name})
		if err := c.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)); err != nil {
			return nil, err
		}
		var size [2]byte
		if _, err := io.ReadFull(c, size[:]); err != nil {
			return nil, err
		}
		body := make([]byte, binary.BigEndian.Uint16(size[:]))
		_, err = io.ReadFull(c, body)
		return body, err
	}
}

// Exchange returns the validated upstream message, without rewriting service
// binding records or dropping any parameters (including ECH).
func (r *Resolver) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	var msg dnsmessage.Message
	if len(query) > 65535 || msg.Unpack(query) != nil || msg.Response || len(msg.Questions) != 1 {
		return nil, errors.New("invalid DNS query")
	}
	var last error
	for _, exchange := range r.exchanges {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		attempt, cancel := context.WithTimeout(ctx, attemptTimeout)
		body, err := exchange(attempt, query)
		if attempt.Err() != nil {
			err = attempt.Err()
		}
		cancel()
		if err == nil {
			var answer dnsmessage.Message
			switch {
			case len(body) > 65535 || answer.Unpack(body) != nil:
				err = errors.New("invalid DNS response")
			case !answer.Response || answer.Truncated || answer.ID != msg.ID || answer.OpCode != msg.OpCode ||
				len(answer.Questions) != 1 || !sameQuestion(answer.Questions[0], msg.Questions[0]):
				err = errors.New("DNS response does not match query")
			case answer.RCode != dnsmessage.RCodeSuccess && answer.RCode != dnsmessage.RCodeNameError:
				err = fmt.Errorf("DNS response: %s", answer.RCode)
			default:
				return body, nil
			}
		}
		last = err
	}
	return nil, fmt.Errorf("encrypted DNS unavailable: %w", last)
}

func sameQuestion(a, b dnsmessage.Question) bool {
	return a.Type == b.Type && a.Class == b.Class && strings.EqualFold(a.Name.String(), b.Name.String())
}

func (r *Resolver) lookup(ctx context.Context, host string, typ dnsmessage.Type) ([]netip.Addr, error) {
	name, err := dnsmessage.NewName(strings.ToLower(strings.TrimSuffix(host, ".")) + ".")
	if err != nil {
		return nil, err
	}
	q := dnsmessage.Question{Name: name, Type: typ, Class: dnsmessage.ClassINET}
	r.mu.Lock()
	entry, hit := r.cache[q]
	r.mu.Unlock()
	if hit && time.Now().Before(entry.until) {
		return entry.addrs, nil
	}
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: uint16(rand.Uint32()), RecursionDesired: true}, Questions: []dnsmessage.Question{q}}
	wire, err := m.Pack()
	if err != nil {
		return nil, err
	}
	body, err := r.Exchange(ctx, wire)
	if err != nil {
		return nil, err
	}
	if err := m.Unpack(body); err != nil {
		return nil, err
	}
	ttl := uint32(600)
	var addrs []netip.Addr
	owner := name.String()
	for range len(m.Answers) + 1 {
		next := ""
		for _, a := range m.Answers {
			if a.Header.Class != q.Class || !strings.EqualFold(a.Header.Name.String(), owner) {
				continue
			}
			switch v := a.Body.(type) {
			case *dnsmessage.CNAMEResource:
				next = v.CNAME.String()
			case *dnsmessage.AResource:
				if typ == dnsmessage.TypeA {
					addrs = append(addrs, netip.AddrFrom4(v.A))
				}
			case *dnsmessage.AAAAResource:
				if typ == dnsmessage.TypeAAAA {
					addrs = append(addrs, netip.AddrFrom16(v.AAAA))
				}
			default:
				continue
			}
			ttl = min(ttl, a.Header.TTL)
		}
		if len(addrs) != 0 || next == "" {
			break
		}
		owner = next
	}
	if len(addrs) == 0 || m.RCode == dnsmessage.RCodeNameError {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	if ttl > 0 {
		r.mu.Lock()
		if len(r.cache) >= 4096 {
			clear(r.cache)
		}
		r.cache[q] = cached{addrs: addrs, until: time.Now().Add(time.Duration(ttl) * time.Second)}
		r.mu.Unlock()
	}
	return addrs, nil
}

// LookupNetIP reports lookup failures as *net.DNSError, not destination
// connection failures.
func (r *Resolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr}, nil
	}
	type result struct {
		addrs []netip.Addr
		err   error
	}
	lookup := func(typ dnsmessage.Type) result {
		addrs, err := r.lookup(ctx, host, typ)
		return result{addrs, err}
	}
	var a, aaaa result
	switch network {
	case "ip4":
		a = lookup(dnsmessage.TypeA)
	case "ip6":
		aaaa = lookup(dnsmessage.TypeAAAA)
	case "ip":
		v6 := make(chan result, 1)
		go func() { v6 <- lookup(dnsmessage.TypeAAAA) }()
		a, aaaa = lookup(dnsmessage.TypeA), <-v6
	default:
		return nil, &net.DNSError{Err: "unknown network", Name: host}
	}
	if len(a.addrs)+len(aaaa.addrs) != 0 {
		out := append([]netip.Addr(nil), a.addrs...)
		return append(out, aaaa.addrs...), nil
	}
	err := a.err
	var notFound *net.DNSError
	if err == nil || (aaaa.err != nil && errors.As(err, &notFound) && notFound.IsNotFound) {
		err = aaaa.err
	}
	if dns, ok := err.(*net.DNSError); ok {
		return nil, dns
	}
	return nil, &net.DNSError{Err: err.Error(), Name: host, UnwrapErr: err, IsTimeout: errors.Is(err, context.DeadlineExceeded)}
}

// Dial wraps the destination dialer without changing HTTP Host or TLS SNI.
func (r *Resolver) Dial(base DialFunc) DialFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return base(ctx, network, address)
		}
		if _, err := netip.ParseAddr(host); err == nil {
			return base(ctx, network, address)
		}
		if !strings.Contains(host, ".") || strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
			return base(ctx, network, address)
		}
		family := "ip"
		if strings.HasSuffix(network, "4") || strings.HasSuffix(network, "6") {
			family += network[len(network)-1:]
		}
		addrs, err := r.LookupNetIP(ctx, family, host)
		if err != nil {
			return nil, err
		}
		var last error
		for i, addr := range addrs {
			attempt := ctx
			cancel := func() {}
			if end, ok := ctx.Deadline(); ok && i+1 < len(addrs) {
				attempt, cancel = context.WithTimeout(ctx, time.Until(end)/time.Duration(len(addrs)-i))
			}
			c, err := base(attempt, network, net.JoinHostPort(addr.String(), port))
			cancel()
			if err == nil {
				return c, nil
			}
			last = err
			if ctx.Err() != nil {
				break
			}
		}
		return nil, last
	}
}

// HTTPTransport retains the standard HTTP transport policy, including proxy
// configuration, while resolving destination addresses through the shield.
func (r *Resolver) HTTPTransport() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = r.Dial(tr.DialContext)
	return tr
}
