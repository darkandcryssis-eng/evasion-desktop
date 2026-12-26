package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestYouTubePhysicalDialChoosesFamilyBeforeDNS(t *testing.T) {
	const addr = "media.googlevideo.com:443"
	for network, want := range map[string]string{"tcp": "tcp4", "tcp4": "tcp4", "tcp6": "tcp6", "udp": "udp"} {
		dial := youtubePhysicalDial(func(_ context.Context, got, dest string) (net.Conn, error) {
			if got != want || dest != addr {
				t.Errorf("physical %s: got %s %s, want %s %s", network, got, dest, want, addr)
			}
			return nil, errMetaDirect
		})
		if _, err := dial(t.Context(), network, addr); !errors.Is(err, errMetaDirect) {
			t.Errorf("physical %s: %v", network, err)
		}
	}
}

func TestYouTubeVPNModeProbesAndSelectsGateway(t *testing.T) {
	a, _ := recoveryFixture(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/generate_204" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		page := make([]byte, youtubePageBytes)
		page[0], page[1] = 0xff, 0xd8
		_, _ = w.Write(page)
	}))
	defer srv.Close()
	tcp := httptest.NewServer(http.NotFoundHandler())
	defer tcp.Close()
	old := youtubeProbeTLS
	youtubeProbeTLS = func(c *tls.Config) { c.InsecureSkipVerify = true }
	defer func() { youtubeProbeTLS = old }()

	var gatewayDials atomic.Int32
	gatewayDown := false
	gateway := gatewayTestDialer(func(ctx context.Context, network, _ string) (net.Conn, error) {
		gatewayDials.Add(1)
		if gatewayDown {
			return nil, errors.New("gateway destination unavailable")
		}
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	})
	var directDials, vpnDials int
	fakeDial := func(calls *int) func(context.Context, string, string) (net.Conn, error) {
		return func(ctx context.Context, network, _ string) (net.Conn, error) {
			(*calls)++
			return (&net.Dialer{}).DialContext(ctx, network, tcp.Listener.Addr().String())
		}
	}
	b := newYouTubeBypass(a.p, fakeDial(&directDials), fakeDial(&vpnDials), gateway)
	b.bindRecovery(a, quietLog)
	dial := func() {
		t.Helper()
		conn, err := b.Router.DialContext(t.Context(), "tcp", "www.youtube.com:443")
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
	}
	dial()
	if gatewayDials.Load() != 0 || directDials != 1 || vpnDials != 0 {
		t.Fatal("the configured gateway changed the initial direct route")
	}
	media, _ := a.p.mediaHost()
	a.enableFallback(t.Context(), a.identity(), media, false, true)
	a.emit()
	if !a.onGateway || a.state.Route != "byo_gateway" || !youtubeHealthy(a.tunnelChecks) || gatewayDials.Load() != 6 {
		t.Fatalf("gateway was not probed and published: route=%q, dials=%d, checks=%+v", a.state.Route, gatewayDials.Load(), a.tunnelChecks)
	}
	dial()
	if gatewayDials.Load() != 7 || directDials != 1 || vpnDials != 0 {
		t.Fatal("selected gateway did not route the connection")
	}
	gatewayDown = true
	dial()
	if gatewayDials.Load() != 8 || directDials != 1 || vpnDials != 1 {
		t.Fatal("a failed gateway connection did not fall back to VPN")
	}
	a.setFallback(false)
	dial()
	if gatewayDials.Load() != 8 || directDials != 2 || vpnDials != 1 {
		t.Fatal("clearing the reserve did not restore the direct route")
	}
}

func TestYouTubeVPNModeDoesNotReselectGatewayFailingOneTLSShape(t *testing.T) {
	a, _ := recoveryFixture(t)
	a.media, _ = a.p.mediaHost()
	a.lastScan = time.Now()
	b := newYouTubeBypass(a.p, nil, nil, nil)
	b.bindRecovery(a, quietLog)
	a.tunnelMeasure = func(context.Context, string, bool) []youtubeCheck { return goodYouTubeChecks(true) }
	failLong := false
	a.gatewayMeasure = func(_ context.Context, _ string, short bool) []youtubeCheck {
		return goodYouTubeChecks(short || !failLong)
	}
	a.measure = func(context.Context, string, bool) []youtubeCheck {
		checks := goodYouTubeChecks(false)
		checks[0].Stage = "transfer"
		checks[0].bytes = 16 << 10
		return checks
	}
	a.enableFallback(t.Context(), a.identity(), a.media, false, true)
	if !a.onGateway {
		t.Fatal("working gateway must be selected initially")
	}
	failLong = true
	a.consecutive = 2
	for range 3 {
		a.round(t.Context())
		if !a.fallback || a.onGateway || !b.Router.UsingTunnel() {
			t.Fatal("VPN should stay selected when the gateway fails the long handshake")
		}
	}
}

func TestYouTubeVPNModeReturnsToVerifiedDirectWhenReserveFails(t *testing.T) {
	a, _ := recoveryFixture(t)
	a.media, _ = a.p.mediaHost()
	b := newYouTubeBypass(a.p, nil, nil, nil)
	b.bindRecovery(a, quietLog)
	vpnWorks := true
	a.tunnelMeasure = func(context.Context, string, bool) []youtubeCheck {
		checks := goodYouTubeChecks(true)
		if !vpnWorks {
			checks[2] = youtubeCheck{Target: "media_transport", Stage: "tls"}
		}
		return checks
	}
	a.measure = func(_ context.Context, name string, _ bool) []youtubeCheck {
		return goodYouTubeChecks(name == "split-forward")
	}
	a.enableFallback(t.Context(), a.identity(), a.media, false, false)
	if !b.Router.UsingTunnel() {
		t.Fatal("healthy VPN reserve was not selected")
	}

	vpnWorks = false
	a.round(t.Context())
	if !b.Router.UsingTunnel() || a.p.current() != "current" {
		t.Fatal("route changed before a direct profile was verified")
	}
	a.round(t.Context())
	if a.p.current() != "split-forward" || a.fallback || b.Router.UsingTunnel() || a.state.Route != "direct" {
		t.Fatalf("failing VPN was retained after verifying direct profile: profile=%q route=%q", a.p.current(), a.state.Route)
	}
}

func TestYouTubeDeepSiteCheckNeedsFullPage(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int
		code int
		want bool
	}{
		{"full page", youtubePageBytes + 1024, 200, true},
		{"frozen early", 16 << 10, 200, false},
		{"empty response", 0, 204, false},
		{"redirect", 0, 302, false},
		{"blocked", 0, 403, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.code)
				_, _ = w.Write(make([]byte, tc.size))
			}))
			defer srv.Close()
			p := &youtubeMux{leases: map[youtubeLease]string{}, dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
			}}
			old := youtubeProbeTLS
			youtubeProbeTLS = func(c *tls.Config) { c.InsecureSkipVerify = true }
			defer func() { youtubeProbeTLS = old }()
			got := p.probe(context.Background(), "active", "site", "https://www.youtube.com/", false)
			if got.OK != tc.want || got.Target != "site" {
				t.Fatalf("got %+v, want ok=%v target=site", got, tc.want)
			}
		})
	}
}

func TestYouTubeImageProbeNeedsLargeJPEG(t *testing.T) {
	for _, tc := range []struct {
		name         string
		size         int
		maxresStatus int
		jpeg         bool
		want         bool
	}{
		{"large JPEG", youtubePageBytes, 200, true, true},
		{"maxres too small", youtubeImageFallbackMinBytes, 200, true, false},
		{"frozen early", 16 << 10, 200, true, false},
		{"empty response", 0, 200, true, false},
		{"wrong format", youtubePageBytes, 200, false, false},
		{"fallback JPEG", youtubeImageFallbackMinBytes, 404, true, true},
		{"fallback too small", youtubeImageFallbackMinBytes - 1, 404, true, false},
		{"no fallback on forbidden", youtubePageBytes, 403, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			paths := make(chan string, 2)
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if got := r.Header.Get("Accept-Encoding"); got != "identity" {
					t.Errorf("Accept-Encoding = %q, want identity", got)
				}
				paths <- r.URL.Path
				if strings.HasSuffix(r.URL.Path, "/maxresdefault.jpg") && tc.maxresStatus != http.StatusOK {
					w.WriteHeader(tc.maxresStatus)
					return
				}
				data := make([]byte, tc.size)
				if tc.jpeg && len(data) >= 2 {
					data[0], data[1] = 0xff, 0xd8
				}
				_, _ = w.Write(data)
			}))
			defer srv.Close()
			a, _ := recoveryFixture(t)
			a.p.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
			}
			old := youtubeProbeTLS
			youtubeProbeTLS = func(c *tls.Config) { c.InsecureSkipVerify = true }
			defer func() { youtubeProbeTLS = old }()
			got := a.p.probeImage(t.Context(), "active", false)
			if got.OK != tc.want || got.Target != "image" {
				t.Fatalf("got %+v, want ok=%v target=image", got, tc.want)
			}
			wantPaths := 1
			if tc.maxresStatus == 404 {
				wantPaths++
			}
			if len(paths) != wantPaths || <-paths != "/vi/M7lc1UVf-VE/maxresdefault.jpg" ||
				wantPaths == 2 && <-paths != "/vi/M7lc1UVf-VE/sddefault.jpg" {
				t.Fatal("unexpected image requests")
			}
		})
	}
}
