package tgproxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/dnsshield"
	"github.com/gorilla/websocket"
	utls "github.com/refraction-networking/utls"
)

var dcIPs = map[int]string{1: "149.154.175.50", 2: "149.154.167.51", 3: "149.154.175.100", 4: "149.154.167.91", 5: "149.154.171.5", 203: "91.105.192.100"}

var dcIPv6s = map[int]string{
	1: "2001:b28:f23d:f001::a",
	2: "2001:67c:4e8:f002::a",
	3: "2001:b28:f23d:f003::a",
	4: "2001:67c:4e8:f004::a",
	5: "2001:b28:f23f:f005::a",
}

var dcMediaIPv6s = map[int]string{
	1: "2001:b28:f23d:f001::e",
	2: "2001:67c:4e8:f002::e",
	3: "2001:b28:f23d:f003::e",
	4: "2001:67c:4e8:f004::e",
	5: "2001:b28:f23f:f005::e",
}

func dcIPv6(dc int, media bool) (string, bool) {
	if media {
		if ip, ok := dcMediaIPv6s[dc]; ok {
			return ip, true
		}
	}
	ip, ok := dcIPv6s[dc]
	return ip, ok
}

var errDialQueue = errors.New("очередь подключений Telegram занята")

type route struct {
	id, host, address string
	tcp               bool
	ipv6              bool
	tunnel            bool
	community         bool
	plain             bool
	fronting          bool
	fromPool          bool
	dc                int
	media             bool
}
type routeHealth struct {
	preferred        bool
	code             string
	reason           string
	inflight         int
	checked          time.Time
	opened           bool
	failures         int
	totalFailures    int
	successes        int
	midStreamDrops   int
	consecutiveDrops int
	lastDropAt       time.Time
	ewmaLifetime     time.Duration
	mediaDownBPS     int64
	retryAt          time.Time
	latency          time.Duration
	success          bool
}
type dialFunc func(context.Context, route) (peer, error)
type router struct {
	cache          *routeCache
	pool           *warmPool
	domains        *domainPool
	mu             sync.Mutex
	health         map[string]routeHealth
	known          map[string]route
	active         map[string]int
	preferTLSUntil map[poolKey]time.Time
	dial           dialFunc
	tunnel         dialFunc
	slots          chan struct{}
	failover       chan struct{}
	background     chan struct{}
	community      bool
	rotation       uint64
}

func newRouter(dial dialFunc, community ...bool) *router {
	r := &router{pool: newWarmPool(), domains: newDomainPool(), health: map[string]routeHealth{}, known: map[string]route{}, active: map[string]int{}, preferTLSUntil: map[poolKey]time.Time{}, slots: make(chan struct{}, 8), failover: make(chan struct{}, 8), background: make(chan struct{}, 3)}
	r.community = len(community) > 0 && community[0]
	if dial == nil {
		dial = newNetworkDialer(&tls.Config{MinVersion: tls.VersionTLS12, ClientSessionCache: tls.NewLRUClientSessionCache(64)})
	}
	r.dial = dial
	return r
}

func (c route) scoped() route {
	if c.media {
		c.id += fmt.Sprintf("/dc%d-media", c.dc)
	} else if c.dc == 203 && !c.tcp && !c.community {
		// DC203 shares the WSS endpoints of DC2.
		c.id += "/dc203"
	}
	return c
}

func relayRoute(dc int, media bool, domain string) route {
	return communityRoute(dc, media, domain, false)
}

func plainRelayRoute(dc int, media bool, domain string) route {
	return communityRoute(dc, media, domain, true)
}

func communityRoute(dc int, media bool, domain string, plain bool) route {
	host := fmt.Sprintf("kws%d.%s", dc, domain)
	id := "relay:" + host
	if plain {
		id = "relay80:" + host
	}
	return (route{id: id, host: host, community: true, plain: plain, dc: dc, media: media}).scoped()
}

func communityRoutes(dc int, media bool, domain string) []route {
	return []route{relayRoute(dc, media, domain), plainRelayRoute(dc, media, domain)}
}

func tcpRoute(dc int, media bool) route {
	return (route{id: fmt.Sprintf("tcp:dc%d", dc), address: net.JoinHostPort(dcIPs[dc], "443"), tcp: true, dc: dc, media: media}).scoped()
}

func tcp6Route(dc int, media bool) (route, bool) {
	ip, ok := dcIPv6(dc, media)
	if !ok {
		return route{}, false
	}
	return (route{id: fmt.Sprintf("tcp6:dc%d", dc), address: net.JoinHostPort(ip, "443"), tcp: true, ipv6: true, dc: dc, media: media}).scoped(), true
}

func wss6Route(dc int, media bool) (route, bool) {
	ip, ok := dcIPv6(dc, media)
	if !ok {
		return route{}, false
	}
	host := fmt.Sprintf("kws%d.web.telegram.org", dc)
	if media {
		host = fmt.Sprintf("kws%d-1.web.telegram.org", dc)
	}
	return (route{id: "wss6:" + host + "@" + ip, host: host, address: net.JoinHostPort(ip, "443"), ipv6: true, dc: dc, media: media}).scoped(), true
}

func tunnelRoute(dc int, media bool) route {
	return (route{id: fmt.Sprintf("vless:dc%d", dc), address: net.JoinHostPort(dcIPs[dc], "443"), tcp: true, tunnel: true, dc: dc, media: media}).scoped()
}

func (c route) isEncryptedWSS() bool {
	return !c.tcp && !c.plain
}

func routesFor(dc int, media bool) []route {
	hostDC := dc
	if dc == 203 {
		hostDC = 2
	}
	hosts := []string{fmt.Sprintf("kws%d.web.telegram.org", hostDC)}
	if media {
		hosts = append([]string{fmt.Sprintf("kws%d-1.web.telegram.org", hostDC)}, hosts...)
	}
	// WebZ WebSocket-over-TLS endpoints as additional official WSS fallback targets.
	hosts = append(hosts, fmt.Sprintf("zws%d.web.telegram.org", hostDC))
	if media {
		hosts = append(hosts, fmt.Sprintf("zws%d-1.web.telegram.org", hostDC))
	}
	var candidates []route
	for _, host := range hosts {
		candidates = append(candidates, route{id: "wss:" + host, host: host, dc: dc, media: media})
		ip := dcIPs[dc]
		if dc == 2 || dc == 4 || dc == 203 {
			ip = "149.154.167.220"
		}
		address := net.JoinHostPort(ip, "443")
		candidates = append(candidates,
			route{id: "wss:" + host + "@" + ip, host: host, address: address, dc: dc, media: media},
			route{id: "front:" + host + "@" + ip, host: host, address: address, fronting: true, dc: dc, media: media},
		)
	}
	for i := range candidates {
		candidates[i] = candidates[i].scoped()
	}
	return candidates
}

func (r *router) failure(id string, cause ...error) {
	if len(cause) > 0 && errors.Is(cause[0], errDialQueue) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	h := r.health[id]
	h.code, h.reason = "channel_error", "Маршрут временно недоступен"
	if len(cause) > 0 {
		h.code, h.reason = routeFailure(cause[0])
	}
	h.failures++
	h.totalFailures++
	h.checked = time.Now()
	h.opened = false
	h.success = false
	h.preferred = false
	if r.cache != nil {
		r.cache.forget(id)
	}
	delay := time.Second << min(h.failures-1, 4)
	if delay > 15*time.Second {
		delay = 15 * time.Second
	}
	if candidate, ok := r.known[id]; ok && candidate.community && !candidate.plain {
		delay = 30 * time.Second << min(h.failures-1, 3)
		if delay > 4*time.Minute {
			delay = 4 * time.Minute
		}
	}
	h.retryAt = time.Now().Add(delay)
	r.health[id] = h
}

// recordDrop records an unexpected mid-stream disconnect on an already-open
// route, penalizing its stability score and activating WSS-over-TLS fallback
// when a non-TLS transport (raw TCP or plain WS) breaks.
func (r *router) recordDrop(candidate route, duration time.Duration, cause error) {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	h := r.health[candidate.id]
	h.code, h.reason = routeFailure(cause)
	h.failures++
	h.totalFailures++
	h.midStreamDrops++
	h.consecutiveDrops++
	h.lastDropAt = now
	h.checked = now
	h.opened = false
	h.success = false
	h.preferred = false
	if duration > 0 {
		if h.ewmaLifetime == 0 {
			h.ewmaLifetime = duration
		} else {
			h.ewmaLifetime = (h.ewmaLifetime*3 + duration) / 4
		}
	}
	// Escalate cooldown more aggressively for repeat mid-stream droppers (up to 60s).
	delay := 4 * time.Second << min(h.consecutiveDrops-1, 4)
	if delay > 60*time.Second {
		delay = 60 * time.Second
	}
	h.retryAt = now.Add(delay)
	r.health[candidate.id] = h
	if !candidate.isEncryptedWSS() && candidate.dc != 0 {
		r.preferTLSUntil[poolKey{candidate.dc, candidate.media}] = now.Add(5 * time.Minute)
	}
	if r.cache != nil {
		r.cache.forget(candidate.id)
	}
}

// recordCleanSession updates session longevity stats when a connection closes
// cleanly, rewarding routes that hold long-lived sessions without breaks.
func (r *router) recordCleanSession(id string, duration time.Duration) {
	if duration <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	h := r.health[id]
	if h.ewmaLifetime == 0 {
		h.ewmaLifetime = duration
	} else {
		h.ewmaLifetime = (h.ewmaLifetime*3 + duration) / 4
	}
	if duration >= 30*time.Second {
		h.consecutiveDrops = 0
	}
	r.health[id] = h
	if r.cache != nil {
		if candidate, ok := r.known[id]; ok && h.success {
			r.cache.rememberWithStats(candidate, h.latency, h.successes, h.midStreamDrops, h.ewmaLifetime)
		}
	}
}

func (r *router) tlsFallbackActiveLocked(dc int, media bool, now time.Time) bool {
	until, ok := r.preferTLSUntil[poolKey{dc, media}]
	return ok && now.Before(until)
}

func (r *router) success(id string, latency time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	h := r.health[id]
	h.failures = 0
	h.successes++
	h.retryAt = time.Time{}
	h.success = true
	h.code, h.reason = "", ""
	h.checked = time.Now()
	if latency > 0 {
		if h.latency == 0 {
			h.latency = latency
		} else {
			h.latency = (h.latency*3 + latency) / 4
		}
	}
	r.health[id] = h
	candidate := r.known[id]
	if candidate.community {
		r.domains.prefer(candidate.dc, strings.TrimPrefix(candidate.host, fmt.Sprintf("kws%d.", candidate.dc)))
	}
	if r.cache != nil {
		r.cache.rememberWithStats(candidate, h.latency, h.successes, h.midStreamDrops, h.ewmaLifetime)
	}
}

func (r *router) connect(ctx context.Context, dc int, media bool) (peer, route, time.Duration, error) {
	return r.connectAvoid(ctx, dc, media, "")
}

// connectAvoid — connect для страхующей попытки: маршрут avoid ещё ждёт первого
// ответа, поэтому прогретый пул пропускается (там чаще всего тот же маршрут),
// а сам avoid исключается из гонки, если есть другие маршруты.
func (r *router) connectAvoid(ctx context.Context, dc int, media bool, avoid string) (peer, route, time.Duration, error) {
	if avoid == "" {
		return r.connectAvoidSet(ctx, dc, media, nil)
	}
	return r.connectAvoidSet(ctx, dc, media, map[string]bool{avoid: true})
}

func (r *router) connectAvoidSet(ctx context.Context, dc int, media bool, avoid map[string]bool) (peer, route, time.Duration, error) {
	return r.connectWithSlots(ctx, dc, media, avoid, false, r.slots, 4*time.Second)
}

func (r *router) connectFailover(ctx context.Context, dc int, media bool, avoid map[string]bool) (peer, route, time.Duration, error) {
	return r.connectWithSlots(ctx, dc, media, avoid, true, r.failover, 2500*time.Millisecond)
}

func (r *router) connectWithSlots(ctx context.Context, dc int, media bool, avoid map[string]bool, failover bool, slots chan struct{}, dialTimeout time.Duration) (peer, route, time.Duration, error) {
	if err := ctx.Err(); err != nil {
		return nil, route{}, 0, err
	}
	started := time.Now()
	if len(avoid) == 0 || failover {
		if p, c, ok := r.takeWarm(ctx, dc, media, avoid); ok {
			return p, c, time.Since(started), nil
		}
	}
	var failures []string
	candidates := routesFor(dc, media)
	now := time.Now()
	r.mu.Lock()
	preferTLS := r.tlsFallbackActiveLocked(dc, media, now)
	if r.community {
		domains := r.domains.forDC(dc)
		start := int(r.rotation % uint64(len(domains)))
		r.rotation++
		var secureRelays, plainRelays []route
		for i := range domains {
			domain := domains[(start+i)%len(domains)]
			secureRelays = append(secureRelays, relayRoute(dc, media, domain))
			plainRelays = append(plainRelays, plainRelayRoute(dc, media, domain))
		}
		sortRelays := func(list []route) {
			sort.SliceStable(list, func(i, j int) bool {
				return routeBefore(list[i], list[j], r.health[list[i].id], r.health[list[j].id], false, now)
			})
		}
		sortRelays(secureRelays)
		sortRelays(plainRelays)
		// Prefer encrypted wss:// community relays first; keep plain ws:// as
		// a secondary fallback so ISP TLS blackholing still recovers quickly.
		var picked []route
		appendUnique := func(list []route, limit int) {
			for _, candidate := range list {
				if len(picked) >= limit {
					break
				}
				if now.Before(r.health[candidate.id].retryAt) {
					continue
				}
				dup := false
				for _, p := range picked {
					if p.id == candidate.id {
						dup = true
						break
					}
				}
				if !dup {
					picked = append(picked, candidate)
				}
			}
		}
		appendUnique(secureRelays, 4)
		appendUnique(plainRelays, 8)
		appendUnique(secureRelays, 8)
		candidates = append(candidates, picked...)
	}
	candidates = append(candidates, tcpRoute(dc, media))
	if r6, ok := tcp6Route(dc, media); ok {
		candidates = append(candidates, r6)
	}
	if r.tunnel != nil {
		candidates = append(candidates, tunnelRoute(dc, media))
	}
	var available []route
	for _, candidate := range candidates {
		if !now.Before(r.health[candidate.id].retryAt) {
			available = append(available, candidate)
		}
	}
	sort.SliceStable(available, func(i, j int) bool {
		ci, cj := available[i], available[j]
		return routeBefore(ci, cj, r.health[ci.id], r.health[cj.id], preferTLS, now)
	})
	if len(avoid) > 0 {
		others := available[:0:0]
		for _, candidate := range available {
			if !avoid[candidate.id] {
				others = append(others, candidate)
			}
		}
		if len(others) > 0 {
			available = others
		} else if failover || len(avoid) > 1 {
			r.mu.Unlock()
			return nil, route{}, 0, errors.New("no alternative Telegram routes available")
		}
	}
	r.mu.Unlock()
	type result struct {
		p       peer
		route   route
		elapsed time.Duration
		err     error
	}
	results := make(chan result, len(available))
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	wssOrder, plainOrder, secureOrder := 0, 0, 0
	for i, candidate := range available {
		delay := time.Duration(wssOrder) * 75 * time.Millisecond
		if !candidate.community && !candidate.tcp && !candidate.tunnel {
			wssOrder++
		}
		if candidate.community {
			if candidate.plain {
				base := 250 * time.Millisecond
				if preferTLS {
					base = 275 * time.Millisecond
				}
				delay = base + time.Duration(plainOrder)*75*time.Millisecond
				plainOrder++
			} else {
				if secureOrder < 2 {
					delay = 100*time.Millisecond + time.Duration(secureOrder)*100*time.Millisecond
				} else {
					delay = 400*time.Millisecond + time.Duration(secureOrder-2)*100*time.Millisecond
				}
				secureOrder++
			}
		}
		if candidate.tcp {
			delay = 350 * time.Millisecond
			if preferTLS {
				delay = 1000 * time.Millisecond
			}
		}
		if candidate.tunnel {
			delay = 250 * time.Millisecond
		}
		go func(i int, candidate route, delay time.Duration) {
			r.mu.Lock()
			h := r.health[candidate.id]
			r.mu.Unlock()
			if routeRank(h) > 0 && (h.success || !preferTLS || candidate.isEncryptedWSS()) {
				delay = time.Duration(i) * 75 * time.Millisecond
			} else if preferTLS && !(candidate.community && candidate.plain) {
				delay = max(delay, time.Duration(i)*75*time.Millisecond)
			}
			timer := time.NewTimer(delay)
			select {
			case <-raceCtx.Done():
				timer.Stop()
				results <- result{route: candidate, err: raceCtx.Err()}
				return
			case <-timer.C:
			}
			p, elapsed, err := r.dialRouteWithSlots(raceCtx, slots, candidate, dialTimeout)
			if err != nil && raceCtx.Err() == nil {
				r.failure(candidate.id, err)
			}
			results <- result{p: p, route: candidate, elapsed: elapsed, err: err}
		}(i, candidate, delay)
	}
	for remaining := len(available); remaining > 0; remaining-- {
		select {
		case <-ctx.Done():
			cancel()
			go func(n int) {
				for range n {
					v := <-results
					if v.p != nil {
						_ = v.p.Close()
					}
				}
			}(remaining)
			return nil, route{}, 0, ctx.Err()
		case v := <-results:
			if v.err == nil && v.p != nil {
				cancel()
				go func(n int) {
					for range n {
						other := <-results
						if other.p != nil {
							_ = other.p.Close()
						}
					}
				}(remaining - 1)
				return v.p, v.route, v.elapsed, nil
			}
			if v.p != nil {
				_ = v.p.Close()
			}
			if v.err != nil && !errors.Is(v.err, context.Canceled) {
				failures = append(failures, v.route.id+": "+v.err.Error())
			}
		}
	}
	if ctx.Err() != nil {
		return nil, route{}, 0, ctx.Err()
	}
	detail := strings.Join(failures, "; ")
	if len(detail) > 1800 {
		detail = detail[:1800]
	}
	return nil, route{}, 0, fmt.Errorf("маршруты Telegram недоступны; повторная проверка не позднее чем через 15 секунд: %s", detail)
}

func tuneSocket(c net.Conn) {
	if tcp, ok := c.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
		_ = tcp.SetReadBuffer(1 << 20)
		_ = tcp.SetWriteBuffer(1 << 20)
	}
}

var frontingSNIs = []string{
	"sprinthost.ru",
	"timeweb.ru",
	"reg.ru",
	"selectel.ru",
	"beget.com",
	"vk.com",
	"ya.ru",
	"ozon.ru",
}

type frontingSNIRotator struct {
	mu        sync.Mutex
	snis      []string
	nextIdx   int
	preferred string
}

var frontingRotator = &frontingSNIRotator{snis: frontingSNIs}

// SetFrontingSNIs updates the Telegram TLS fronting SNI rotation list from a
// signed rules bundle. Passing an empty slice restores the built-in defaults.
func SetFrontingSNIs(snis []string) {
	cleaned := make([]string, 0, len(snis))
	for _, s := range snis {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			cleaned = append(cleaned, s)
		}
	}
	frontingRotator.mu.Lock()
	defer frontingRotator.mu.Unlock()
	if len(cleaned) == 0 {
		frontingRotator.snis = frontingSNIs
	} else {
		frontingRotator.snis = cleaned
	}
	frontingRotator.nextIdx = 0
	frontingRotator.preferred = ""
}

func (f *frontingSNIRotator) pick(exclude string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.preferred != "" && f.preferred != exclude {
		return f.preferred
	}
	for range len(f.snis) {
		sni := f.snis[f.nextIdx%len(f.snis)]
		f.nextIdx++
		if sni != exclude {
			return sni
		}
	}
	return f.snis[0]
}

func (f *frontingSNIRotator) markSuccess(sni string) {
	f.mu.Lock()
	f.preferred = sni
	f.mu.Unlock()
}

func (f *frontingSNIRotator) markFailure(sni string) {
	f.mu.Lock()
	if f.preferred == sni {
		f.preferred = ""
	}
	f.mu.Unlock()
}

func nextFrontingSNI() string {
	return frontingRotator.pick("")
}

const browserUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36"

func hostWithoutPort(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

func browserWSHeaders(candidate route) http.Header {
	headers := http.Header{}
	host := strings.ToLower(hostWithoutPort(candidate.host))
	origin := "https://web.telegram.org"
	if !candidate.community && !strings.HasSuffix(host, ".telegram.org") && host != "telegram.org" {
		if candidate.plain {
			origin = "http://" + candidate.host
		} else {
			origin = "https://" + candidate.host
		}
	}
	headers.Set("Origin", origin)
	headers.Set("User-Agent", browserUserAgent)
	headers.Set("Accept-Language", "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7")
	headers.Set("Cache-Control", "no-cache")
	headers.Set("Pragma", "no-cache")
	return headers
}

func verifyFrontingCertificates(certs []*x509.Certificate, expectedHost string, roots *x509.CertPool) error {
	if len(certs) == 0 {
		return errors.New("fronting: empty certificate chain")
	}
	if expectedHost == "" {
		return errors.New("fronting: empty expected host")
	}
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{
		DNSName:       expectedHost,
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return err
}

var utlsSessionCache = utls.NewLRUClientSessionCache(128)

func dialUTLS(ctx context.Context, rawConn net.Conn, serverName string, candidate route, baseConfig *tls.Config) (net.Conn, error) {
	var roots *x509.CertPool
	var minVersion uint16 = tls.VersionTLS12
	if baseConfig != nil {
		roots = baseConfig.RootCAs
		if baseConfig.MinVersion != 0 {
			minVersion = baseConfig.MinVersion
		}
	}
	uConfig := &utls.Config{
		ServerName:                         hostWithoutPort(serverName),
		RootCAs:                            roots,
		MinVersion:                         minVersion,
		ClientSessionCache:                 utlsSessionCache,
		PreferSkipResumptionOnNilExtension: true,
	}
	if candidate.fronting {
		// SNI belongs to the masking host, while the peer certificate chain
		// must still match Telegram's expected DNSName.
		uConfig.InsecureSkipVerify = true
		expectedHost := hostWithoutPort(candidate.host)
		uConfig.VerifyConnection = func(state utls.ConnectionState) error {
			return verifyFrontingCertificates(state.PeerCertificates, expectedHost, roots)
		}
	}
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
	if err != nil {
		return nil, err
	}
	for _, ext := range spec.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = []string{"http/1.1"}
		}
	}
	uConn := utls.UClient(rawConn, uConfig, utls.HelloCustom)
	if err := uConn.ApplyPreset(&spec); err != nil {
		return nil, err
	}
	if err := uConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return uConn, nil
}

func newNetworkDialer(config *tls.Config) dialFunc {
	return func(ctx context.Context, candidate route) (peer, error) {
		operationCtx := ctx
		d := net.Dialer{Timeout: 6 * time.Second, KeepAlive: 30 * time.Second}
		dial := dnsshield.Default.Dial(d.DialContext)
		if candidate.tcp {
			network := "tcp"
			if candidate.ipv6 {
				network = "tcp6"
			}
			c, err := dial(ctx, network, candidate.address)
			if err == nil {
				tuneSocket(c)
				return &tcpPeer{c}, nil
			}
			return nil, err
		}
		scheme := "wss"
		if candidate.plain {
			scheme = "ws"
		}
		dialOnce := func(attemptCtx context.Context, serverName string) (peer, error) {
			ws := websocket.Dialer{
				HandshakeTimeout: 6 * time.Second,
				ReadBufferSize:   256 << 10,
				WriteBufferSize:  256 << 10,
				Subprotocols:     []string{"binary"},
			}
			var stopCancel func() bool
			defer func() {
				if stopCancel != nil {
					stopCancel()
				}
			}()
			dialRaw := func(ctx context.Context, network, address string) (net.Conn, error) {
				if candidate.address != "" {
					address = candidate.address
				}
				if candidate.ipv6 {
					network = "tcp6"
				}
				c, err := dial(ctx, network, address)
				if err == nil {
					tuneSocket(c)
					// Gorilla cancels its inner handshake context after a successful dial.
					// Only watch our attempt context, or the winning socket is closed.
					stopCancel = context.AfterFunc(attemptCtx, func() { _ = c.Close() })
				}
				return c, err
			}
			if candidate.plain {
				ws.NetDialContext = dialRaw
			} else {
				ws.NetDialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
					rawConn, err := dialRaw(ctx, network, address)
					if err != nil {
						return nil, err
					}
					tlsConn, err := dialUTLS(ctx, rawConn, serverName, candidate, config)
					if err != nil {
						_ = rawConn.Close()
						return nil, err
					}
					return tlsConn, nil
				}
			}
			c, response, err := ws.DialContext(attemptCtx, scheme+"://"+candidate.host+"/apiws", browserWSHeaders(candidate))
			if err != nil {
				if response != nil && response.Body != nil {
					_ = response.Body.Close()
				}
				return nil, err
			}
			return newWSPeer(c), nil
		}
		if !candidate.fronting {
			return dialOnce(operationCtx, candidate.host)
		}
		firstSNI := frontingRotator.pick("")
		firstCtx := operationCtx
		var cancelFirst context.CancelFunc
		if deadline, ok := operationCtx.Deadline(); ok {
			if remaining := time.Until(deadline); remaining > 500*time.Millisecond {
				firstCtx, cancelFirst = context.WithTimeout(operationCtx, remaining/2)
			}
		}
		p, err := dialOnce(firstCtx, firstSNI)
		if cancelFirst != nil {
			cancelFirst()
		}
		if err == nil {
			frontingRotator.markSuccess(firstSNI)
			return p, nil
		}
		frontingRotator.markFailure(firstSNI)
		if operationCtx.Err() != nil {
			return nil, err
		}
		backupSNI := frontingRotator.pick(firstSNI)
		p, backupErr := dialOnce(operationCtx, backupSNI)
		if backupErr == nil {
			frontingRotator.markSuccess(backupSNI)
			return p, nil
		}
		frontingRotator.markFailure(backupSNI)
		return nil, backupErr
	}
}

func routeRank(h routeHealth) int {
	if h.success {
		return 2
	}
	if h.preferred {
		return 1
	}
	return 0
}

// stabilityScore returns a [0.01, 1.0] score prioritizing connection stability
// and session longevity over raw handshake speed.
func stabilityScore(h routeHealth, now time.Time) float64 {
	if h.successes == 0 && h.totalFailures == 0 && h.midStreamDrops == 0 {
		if h.preferred {
			return 0.70
		}
		return 0.50
	}
	penalties := float64(h.totalFailures) + float64(h.midStreamDrops)*2.0
	score := (float64(h.successes) + 1.0) / (float64(h.successes) + penalties + 2.0)
	if !h.lastDropAt.IsZero() {
		age := now.Sub(h.lastDropAt)
		if age >= 0 && age < 10*time.Minute {
			decay := 1.0 - float64(age)/float64(10*time.Minute)
			score -= 0.25 * decay * float64(min(max(h.consecutiveDrops, 1), 3))
		}
	}
	if h.ewmaLifetime >= 60*time.Second {
		score += 0.10
	} else if h.ewmaLifetime >= 20*time.Second {
		score += 0.05
	}
	if score < 0.01 {
		return 0.01
	}
	if score > 1.0 {
		return 1.0
	}
	return score
}

// routeScore combines stability (dominant) and latency (secondary tie-breaker).
func routeScore(h routeHealth, now time.Time) float64 {
	stab := stabilityScore(h, now)
	latMS := float64(h.latency.Milliseconds())
	if latMS < 0 {
		latMS = 0
	}
	if latMS > 2000 {
		latMS = 2000
	}
	return stab*1000.0 - latMS*0.1
}

func routeBefore(a, b route, ha, hb routeHealth, preferTLS bool, now time.Time) bool {
	if ha.success != hb.success {
		return ha.success
	}
	preferA := a.isEncryptedWSS() && (!a.community || routeRank(ha) > 0)
	preferB := b.isEncryptedWSS() && (!b.community || routeRank(hb) > 0)
	if preferTLS && preferA != preferB {
		return preferA
	}
	if routeRank(ha) != routeRank(hb) {
		return routeRank(ha) > routeRank(hb)
	}
	sa, sb := routeScore(ha, now), routeScore(hb, now)
	if a.media && b.media && ha.success && hb.success {
		sa += mediaRouteBonus(ha)
		sb += mediaRouteBonus(hb)
	}
	if sa != sb {
		return sa > sb
	}
	return routeRank(ha) > 0 && ha.latency < hb.latency
}

func mediaRouteBonus(h routeHealth) float64 {
	rate := float64(h.mediaDownBPS)
	return 120 * rate / (rate + (256 << 10))
}

// bestCandidates возвращает до n маршрутов в порядке стабильности и латентности,
// пропуская те, что ещё отдыхают после сбоя.
func (r *router) bestCandidates(dc int, media bool, n int) []route {
	candidates := routesFor(dc, media)
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	preferTLS := r.tlsFallbackActiveLocked(dc, media, now)
	if r.community {
		var relays []route
		for _, domain := range r.domains.forDC(dc) {
			relays = append(relays, communityRoutes(dc, media, domain)...)
		}
		candidates = append(candidates, relays...)
	}
	if r.tunnel != nil {
		candidates = append([]route{tunnelRoute(dc, media)}, candidates...)
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		ci, cj := candidates[i], candidates[j]
		return routeBefore(ci, cj, r.health[ci.id], r.health[cj.id], preferTLS, now)
	})
	var out []route
	for _, candidate := range candidates {
		if now.Before(r.health[candidate.id].retryAt) {
			continue
		}
		out = append(out, candidate)
		if len(out) == n {
			break
		}
	}
	return out
}

// probeRoutes фоново проверяет лучшие маршруты полноценным MTProto-рукопожатием:
// мёртвый маршрут уходит в отдых, живой подтверждается и обновляет латентность.
func (r *router) probeRoutes(ctx context.Context, dc int, media bool, n int) {
	var wg sync.WaitGroup
	for _, candidate := range r.bestCandidates(dc, media, n) {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.probeRoute(ctx, candidate, 4*time.Second)
		}()
	}
	wg.Wait()
}

// warmBest пополняет тёплый пул по лучшему проверенному маршруту.
func (r *router) warmBest(dc int, media bool) {
	count := 1
	if media {
		count = 2
	}
	candidates := r.bestCandidates(dc, media, count+2)
	if len(candidates) == 0 {
		return
	}
	best := make([]route, 0, count)
	r.mu.Lock()
	for _, candidate := range candidates {
		if candidate.tcp {
			continue
		}
		h := r.health[candidate.id]
		if len(best) == 0 {
			if routeRank(h) <= 0 {
				continue
			}
		} else if !h.success {
			continue
		}
		best = append(best, candidate)
		if len(best) == count {
			break
		}
	}
	r.mu.Unlock()
	if len(best) == 0 {
		return
	}
	r.warm(dc, media, best...)
}

func (r *router) latencyHint(id string) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.health[id].latency
}

func (r *router) isVerified(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	h := r.health[id]
	return h.success && h.failures == 0
}
