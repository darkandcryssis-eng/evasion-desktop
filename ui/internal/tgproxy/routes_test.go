package tgproxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

type inertPeer struct{}

func (inertPeer) Read([]byte) (int, error)           { return 0, io.EOF }
func (inertPeer) WritePacket(io.Reader, int64) error { return nil }
func (inertPeer) Close() error                       { return nil }

func TestHedgedRouteCancelsStalledAlternative(t *testing.T) {
	canceled := make(chan struct{})
	r := newRouter(func(ctx context.Context, candidate route) (peer, error) {
		if candidate.address == "" {
			<-ctx.Done()
			close(canceled)
			return nil, ctx.Err()
		}
		return inertPeer{}, nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	started := time.Now()
	p, candidate, _, err := r.connect(ctx, 2, false)
	if err != nil || p == nil || candidate.address == "" || time.Since(started) > time.Second {
		t.Fatalf("fast route not selected: %+v %v", candidate, err)
	}
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("slow route was not canceled")
	}
}

func TestCommunityFallbackIsOptionalAndUsesRequestedDC(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		var seen atomic.Bool
		r := newRouter(func(_ context.Context, candidate route) (peer, error) {
			if candidate.community {
				seen.Store(true)
				if !strings.HasPrefix(candidate.host, "kws203.") {
					return nil, errors.New("wrong community data center")
				}
				return inertPeer{}, nil
			}
			return nil, errors.New("direct route unavailable")
		}, enabled)
		p, candidate, _, err := r.connect(context.Background(), 203, false)
		if seen.Load() != enabled || (enabled && (err != nil || p == nil || !candidate.community)) || (!enabled && err == nil) {
			t.Fatalf("community=%v route=%+v error=%v", enabled, candidate, err)
		}
		if p != nil {
			_ = p.Close()
		}
	}
}

func TestRouteHealthSeparatesRegularMediaAndSharedDC(t *testing.T) {
	for _, pair := range [][2]route{
		{routesFor(4, false)[0], routesFor(4, true)[3]},
		{relayRoute(4, false, communityDomains[0]), relayRoute(4, true, communityDomains[0])},
		{tcpRoute(4, false), tcpRoute(4, true)},
		{routesFor(2, false)[0], routesFor(203, false)[0]},
	} {
		r := newRouter(nil)
		r.success(pair[0].id, time.Millisecond)
		r.failure(pair[1].id)
		if !r.health[pair[0].id].success || r.health[pair[1].id].failures != 1 {
			t.Fatalf("failure on %s changed health of %s", pair[1].id, pair[0].id)
		}
	}
}

func TestLocalDialQueueDoesNotCoolDownRoute(t *testing.T) {
	var dials atomic.Int32
	r := newRouter(func(context.Context, route) (peer, error) {
		dials.Add(1)
		return &noncePeer{}, nil
	})
	candidate := routesFor(4, true)[0]
	r.success(candidate.id, time.Millisecond)
	for range cap(r.background) {
		r.background <- struct{}{}
	}
	r.probeRoute(t.Context(), candidate, 20*time.Millisecond)
	h := r.health[candidate.id]
	if dials.Load() != 0 || !h.success || h.failures != 0 || !h.retryAt.IsZero() {
		t.Fatal("a local queue timeout was treated as a remote failure", h)
	}
}

func TestForegroundDialBudgetStartsAfterQueue(t *testing.T) {
	const budget = 100 * time.Millisecond
	candidate := routesFor(2, true)[0]
	r := newRouter(func(ctx context.Context, _ route) (peer, error) {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) < budget/2 {
			return nil, errors.New("queue consumed the network dial budget")
		}
		return inertPeer{}, nil
	})
	for range cap(r.slots) {
		r.slots <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	timer := time.AfterFunc(2*budget, func() { <-r.slots })
	defer timer.Stop()
	p, _, err := r.dialRouteTimed(ctx, candidate, budget)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.Close()
}

func TestBackgroundDialsLeaveRoomForNewConnections(t *testing.T) {
	started := make(chan struct{}, 8)
	r := newRouter(func(ctx context.Context, candidate route) (peer, error) {
		if candidate.dc == 4 {
			started <- struct{}{}
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return inertPeer{}, nil
	})
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	done := make(chan struct{}, cap(r.slots))
	defer func() {
		cancel()
		for range cap(done) {
			<-done
		}
	}()
	for range cap(done) {
		go func() {
			_, _ = r.dialBackground(ctx, routesFor(4, false)[0])
			done <- struct{}{}
		}()
	}
	for range cap(r.background) {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("background dials did not start")
		}
	}
	if got := len(r.slots); got != 0 {
		t.Fatalf("background dials occupied %d foreground slots", got)
	}
	p, err := r.dialRoute(ctx, routesFor(2, false)[0])
	if err != nil {
		t.Fatal("background dials blocked a client connection", err)
	}
	_ = p.Close()
}

func TestCooldownIsBoundedAndRecoveredRouteResetsFailures(t *testing.T) {
	var calls atomic.Int32
	r := newRouter(func(context.Context, route) (peer, error) { calls.Add(1); return nil, errors.New("offline") })
	_, _, _, _ = r.connect(context.Background(), 2, false)
	first := calls.Load()
	_, _, _, _ = r.connect(context.Background(), 2, false)
	if calls.Load() != first {
		t.Fatal("cooldown did not suppress repeated network attempts")
	}
	for range 20 {
		r.failure("test")
	}
	if time.Until(r.health["test"].retryAt) > 16*time.Second {
		t.Fatal("backoff exceeds recovery bound")
	}
	r.success("test", time.Millisecond)
	if r.health["test"].failures != 0 || !r.health["test"].retryAt.IsZero() {
		t.Fatal("successful route did not recover")
	}
}

func TestCommunityWSSPreferredOverPlainWSOnColdConnect(t *testing.T) {
	r := newRouter(func(ctx context.Context, c route) (peer, error) {
		if !c.community {
			return nil, errors.New("official blocked")
		}
		return inertPeer{}, nil
	}, true)
	defer r.pool.close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	p, got, _, err := r.connect(ctx, 2, false)
	if err != nil {
		t.Fatalf("connect failed: %v", err)
	}
	_ = p.Close()
	if !got.community || got.plain {
		t.Fatalf("expected encrypted community wss:// route first, got %+v", got)
	}
}

func TestFrontingSNIRotation(t *testing.T) {
	rot := &frontingSNIRotator{snis: frontingSNIs}
	seen := map[string]bool{}
	for range len(frontingSNIs) {
		sni := rot.pick("")
		if sni == "" || strings.Contains(sni, "telegram") {
			t.Fatalf("invalid fronting SNI: %q", sni)
		}
		seen[sni] = true
	}
	if len(seen) < 4 {
		t.Fatalf("expected SNI rotation across multiple domains, got %v", seen)
	}
}

func TestFrontingFallsBackToWorkingSNIWhenOneSNIBlocked(t *testing.T) {
	frontingRotator.mu.Lock()
	prevPreferred, prevIdx := frontingRotator.preferred, frontingRotator.nextIdx
	frontingRotator.preferred = ""
	frontingRotator.nextIdx = 0
	frontingRotator.mu.Unlock()
	t.Cleanup(func() {
		frontingRotator.mu.Lock()
		frontingRotator.preferred, frontingRotator.nextIdx = prevPreferred, prevIdx
		frontingRotator.mu.Unlock()
	})

	blockedSNI := frontingSNIs[0]
	roots, validCert := generateTestCAAndCert(t, []string{"*.web.telegram.org"})
	var mu sync.Mutex
	var attempted []string
	upgrader := websocket.Upgrader{
		Subprotocols: []string{"binary"},
		CheckOrigin:  func(*http.Request) bool { return true },
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		_, _, _ = c.ReadMessage()
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{validCert},
		NextProtos:   []string{"http/1.1"},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			attempted = append(attempted, hello.ServerName)
			mu.Unlock()
			if hello.ServerName == blockedSNI {
				return nil, errors.New("sni blocked by dpi")
			}
			return nil, nil
		},
	}
	srv.StartTLS()
	defer srv.Close()

	dial := newNetworkDialer(&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots})
	candidate := route{
		id:       "front:kws2.web.telegram.org@fallback",
		host:     "kws2.web.telegram.org",
		address:  srv.Listener.Addr().String(),
		fronting: true,
		dc:       2,
	}
	p1, err := dial(context.Background(), candidate)
	if err != nil {
		t.Fatalf("expected fallback to second SNI to succeed, got %v", err)
	}
	_ = p1.Close()
	p2, err := dial(context.Background(), candidate)
	if err != nil {
		t.Fatalf("expected subsequent dial to reuse working SNI, got %v", err)
	}
	_ = p2.Close()

	mu.Lock()
	got := append([]string(nil), attempted...)
	mu.Unlock()
	if len(got) != 3 || got[0] != blockedSNI || got[1] == blockedSNI || got[2] != got[1] {
		t.Fatalf("expected [blocked, working, working], got %v", got)
	}
}

func TestFrontingFallsBackWhenFirstSNIStalls(t *testing.T) {
	frontingRotator.mu.Lock()
	prevPreferred, prevIdx := frontingRotator.preferred, frontingRotator.nextIdx
	frontingRotator.preferred = ""
	frontingRotator.nextIdx = 0
	frontingRotator.mu.Unlock()
	t.Cleanup(func() {
		frontingRotator.mu.Lock()
		frontingRotator.preferred, frontingRotator.nextIdx = prevPreferred, prevIdx
		frontingRotator.mu.Unlock()
	})

	stalledSNI := frontingSNIs[0]
	roots, validCert := generateTestCAAndCert(t, []string{"*.web.telegram.org"})
	stallDone := make(chan struct{})
	defer close(stallDone)
	upgrader := websocket.Upgrader{
		Subprotocols: []string{"binary"},
		CheckOrigin:  func(*http.Request) bool { return true },
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		_, _, _ = c.ReadMessage()
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{validCert},
		NextProtos:   []string{"http/1.1"},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if hello.ServerName == stalledSNI {
				select {
				case <-stallDone:
				case <-time.After(3 * time.Second):
				}
				return nil, errors.New("stalled")
			}
			return nil, nil
		},
	}
	srv.StartTLS()
	defer srv.Close()

	dial := newNetworkDialer(&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots})
	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()
	p, err := dial(ctx, route{
		id:       "front:kws2.web.telegram.org@stall-fallback",
		host:     "kws2.web.telegram.org",
		address:  srv.Listener.Addr().String(),
		fronting: true,
		dc:       2,
	})
	if err != nil {
		t.Fatalf("expected fallback after stalled first SNI, got %v", err)
	}
	_ = p.Close()
}

func generateTestCAAndCert(t *testing.T, dnsNames []string) (*x509.CertPool, tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return roots, tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
	}
}

func startTestWSSServer(t *testing.T, cert tls.Certificate) (*httptest.Server, *sync.Mutex, *string, *http.Header) {
	t.Helper()
	var mu sync.Mutex
	var gotSNI string
	var gotHeaders http.Header
	upgrader := websocket.Upgrader{
		Subprotocols: []string{"binary"},
		CheckOrigin:  func(*http.Request) bool { return true },
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotHeaders = r.Header.Clone()
		mu.Unlock()
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		_, _, _ = c.ReadMessage()
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			gotSNI = hello.ServerName
			mu.Unlock()
			return nil, nil
		},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, &mu, &gotSNI, &gotHeaders
}

func TestFrontingVerifiesTelegramDNSNameAndSendsBrowserHeaders(t *testing.T) {
	roots, validCert := generateTestCAAndCert(t, []string{"*.web.telegram.org"})
	srv, mu, gotSNI, gotHeaders := startTestWSSServer(t, validCert)

	dial := newNetworkDialer(&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots})
	candidate := route{
		id:       "front:kws2.web.telegram.org@test",
		host:     "kws2.web.telegram.org",
		address:  srv.Listener.Addr().String(),
		fronting: true,
		dc:       2,
	}
	p, err := dial(context.Background(), candidate)
	if err != nil {
		t.Fatalf("expected valid Telegram cert fronting dial to succeed, got %v", err)
	}
	_ = p.Close()

	mu.Lock()
	sni := *gotSNI
	headers := *gotHeaders
	mu.Unlock()
	if sni == "" || sni == candidate.host {
		t.Fatalf("expected masking SNI, got %q", sni)
	}
	if got := headers.Get("Origin"); got != "https://web.telegram.org" {
		t.Fatalf("Origin = %q, want https://web.telegram.org", got)
	}
	if ua := headers.Get("User-Agent"); !strings.Contains(ua, "Chrome/") {
		t.Fatalf("expected browser User-Agent, got %q", ua)
	}
	if al := headers.Get("Accept-Language"); al == "" {
		t.Fatal("expected Accept-Language header")
	}
}

func TestFrontingRejectsMITMCertificateSignedByTrustedCA(t *testing.T) {
	// Even if a MITM certificate is signed by a CA trusted by the client (e.g.
	// a rogue/ISP root CA), a certificate issued for a non-Telegram DNS name
	// (including the masking SNI itself) must be rejected.
	roots, mitmCert := generateTestCAAndCert(t, []string{"sprinthost.ru", "evil.example"})
	srv, _, _, _ := startTestWSSServer(t, mitmCert)

	dial := newNetworkDialer(&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots})
	candidate := route{
		id:       "front:kws2.web.telegram.org@mitm",
		host:     "kws2.web.telegram.org",
		address:  srv.Listener.Addr().String(),
		fronting: true,
		dc:       2,
	}
	p, err := dial(context.Background(), candidate)
	if err == nil {
		_ = p.Close()
		t.Fatal("MITM certificate for wrong DNSName was accepted by fronting dialer")
	}
}

func TestFrontingRejectsUntrustedCA(t *testing.T) {
	trustedRoots, _ := generateTestCAAndCert(t, []string{"*.web.telegram.org"})
	_, untrustedCert := generateTestCAAndCert(t, []string{"*.web.telegram.org"})
	srv, _, _, _ := startTestWSSServer(t, untrustedCert)

	dial := newNetworkDialer(&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: trustedRoots})
	candidate := route{
		id:       "front:kws2.web.telegram.org@untrusted",
		host:     "kws2.web.telegram.org",
		address:  srv.Listener.Addr().String(),
		fronting: true,
		dc:       2,
	}
	p, err := dial(context.Background(), candidate)
	if err == nil {
		_ = p.Close()
		t.Fatal("certificate from untrusted CA was accepted by fronting dialer")
	}
}
