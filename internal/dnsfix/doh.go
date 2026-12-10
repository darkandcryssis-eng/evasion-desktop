package dnsfix

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// DefaultEndpoints — DoH-резолверы по IP: им не нужен собственный DNS, а
// сертификаты выписаны и на сами адреса.
var DefaultEndpoints = []string{
	"https://1.1.1.1/dns-query",
	"https://8.8.8.8/dns-query",
	"https://9.9.9.9/dns-query",
	"https://1.0.0.1/dns-query",
	"https://8.8.4.4/dns-query",
}

const (
	minCacheTTL = 60 * time.Second
	maxCacheTTL = 10 * time.Minute
)

type cached struct {
	addrs []netip.Addr
	until time.Time
}

// Resolver спрашивает адреса у DoH и помнит их до истечения TTL.
type Resolver struct {
	Endpoints []string
	Client    *http.Client
	Now       func() time.Time
	Exchange  func(context.Context, []byte) ([]byte, error)

	mu    sync.Mutex
	cache map[string]cached
	best  int // резолвер, ответивший последним, — его спрашиваем первым
}

// NewResolver — резолвер с адресами по умолчанию.
func NewResolver() *Resolver {
	return &Resolver{
		Endpoints: DefaultEndpoints,
		Client: &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{
			Proxy:               nil,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			ForceAttemptHTTP2:   true,
			MaxIdleConnsPerHost: 2,
			IdleConnTimeout:     90 * time.Second,
		}},
	}
}

func (r *Resolver) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Cached — адреса из кэша, если они ещё действуют.
func (r *Resolver) Cached(name string) ([]netip.Addr, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.cache[name]
	if !ok || r.now().After(c.until) {
		return nil, false
	}
	return c.addrs, true
}

// Resolve возвращает адреса IPv4 и IPv6 имени (из кэша или от DoH).
func (r *Resolver) Resolve(ctx context.Context, name string) ([]netip.Addr, error) {
	if addrs, ok := r.Cached(name); ok {
		return addrs, nil
	}
	r.mu.Lock()
	start := r.best
	r.mu.Unlock()
	var lastErr error
	endpoints := r.Endpoints
	if r.Exchange != nil {
		endpoints = []string{""}
	}
	for i := range endpoints {
		idx := (start + i) % len(endpoints)
		v4, ttl4, err := r.ask(ctx, endpoints[idx], name, TypeA)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				break
			}
			continue
		}
		v6, ttl6, _ := r.ask(ctx, endpoints[idx], name, TypeAAAA)
		addrs := append(v4, v6...)
		ttl := ttl4
		if ttl6 != 0 && (ttl == 0 || ttl6 < ttl) {
			ttl = ttl6
		}
		r.store(name, addrs, time.Duration(ttl)*time.Second, idx)
		if len(addrs) == 0 {
			return nil, errors.New("dnsfix: у имени нет адресов")
		}
		return addrs, nil
	}
	if lastErr == nil {
		lastErr = errors.New("dnsfix: нет DoH-резолверов")
	}
	return nil, lastErr
}

func (r *Resolver) store(name string, addrs []netip.Addr, ttl time.Duration, best int) {
	ttl = min(max(ttl, minCacheTTL), maxCacheTTL)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cache == nil {
		r.cache = map[string]cached{}
	}
	if len(r.cache) > 4096 { // узлов googlevideo много — старое выбрасываем целиком
		r.cache = map[string]cached{}
	}
	r.cache[name] = cached{addrs: addrs, until: r.now().Add(ttl)}
	r.best = best
}

func (r *Resolver) ask(ctx context.Context, endpoint, name string, qtype uint16) ([]netip.Addr, uint32, error) {
	query, err := BuildQuery(uint16(rand.N(1<<16)), name, qtype)
	if err != nil {
		return nil, 0, err
	}
	if r.Exchange != nil {
		answer, err := r.Exchange(ctx, query)
		if err != nil {
			return nil, 0, err
		}
		return ParseAnswers(answer)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(query))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	client := r.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/dns-message") {
		return nil, 0, errors.New("dnsfix: DoH ответил " + resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, 0, err
	}
	return ParseAnswers(body)
}

// Matcher решает, подменять ли ответ для имени: само имя или его поддомен.
type Matcher []string

// YouTube — домены YouTube и его видеосети.
var YouTube = Matcher{"youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "ggpht.com", "youtube-nocookie.com", "youtubei.googleapis.com", "youtubekids.com"}

// Match сообщает, относится ли имя к доменам подмены.
func (m Matcher) Match(name string) bool {
	for _, d := range m {
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}
