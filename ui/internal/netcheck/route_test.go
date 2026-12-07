package netcheck

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDiscordClientProbeStages(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != DiscordAPI.Path {
			t.Errorf("request path: %s", r.URL.Path)
		}
		_, _ = io.WriteString(w, `{"url":"wss://gateway.discord.gg"}`)
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	for _, tc := range []struct {
		name, route string
		status      int
		codes       []string
	}{
		{"direct", RouteDirect, 200, []string{"route_ok", "dns_ok", "tcp_ok", "tls_ok", "https_ok"}},
		{"proxy", RouteEvasionProxy, 200, []string{"route_ok", "tcp_ok", "proxy_ok", "tls_ok", "https_ok"}},
		{"system proxy", RouteSystemProxy, 200, []string{"route_ok", "tcp_ok", "proxy_ok", "tls_ok", "https_ok"}},
		{"proxy unavailable", RouteEvasionProxy, 0, []string{"route_ok", "tcp_error"}},
		{"CONNECT refused", RouteEvasionProxy, 502, []string{"route_ok", "tcp_ok", "proxy_error"}},
		{"CONNECT closed", RouteEvasionProxy, 0, []string{"route_ok", "tcp_ok", "proxy_eof"}},
		{"unknown", RouteUnknown, 0, []string{"route_error"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			endpoint := DiscordAPI
			endpoint.Host = "example.com"
			result := check(context.Background(), endpoint, probeNetwork{
				requireProxy: true,
				route: func(context.Context, string) (ProxyRoute, error) {
					switch tc.route {
					case RouteEvasionProxy, RouteSystemProxy:
						return ProxyRoute{Kind: tc.route, Address: "proxy"}, nil
					case RouteUnknown:
						return ProxyRoute{}, errors.New("cannot read client route")
					default:
						return ProxyRoute{}, nil
					}
				},
				lookup: func(context.Context, string) ([]net.IPAddr, error) {
					if tc.route != RouteDirect {
						t.Error("unexpected direct DNS lookup")
					}
					return nil, nil
				},
				dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
					switch addr {
					case "example.com:443":
						if tc.route != RouteDirect {
							t.Error("unexpected direct dial")
						}
						return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
					case "proxy":
						if tc.name == "proxy unavailable" {
							return nil, errors.New("proxy unavailable")
						}
						client, proxy := net.Pipe()
						go func() {
							defer proxy.Close()
							reader := bufio.NewReader(proxy)
							req, err := http.ReadRequest(reader)
							if err != nil || req.Method != http.MethodConnect || req.Host != "example.com:443" {
								return
							}
							if tc.status == 0 {
								return
							}
							if tc.status == 502 {
								_, _ = io.WriteString(proxy, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
								return
							}
							upstream, err := net.Dial("tcp", server.Listener.Addr().String())
							if err != nil {
								return
							}
							defer upstream.Close()
							_, _ = io.WriteString(proxy, "HTTP/1.1 200 Connection Established\r\n\r\n")
							go func() { _, _ = io.Copy(upstream, reader) }()
							_, _ = io.Copy(proxy, upstream)
						}()
						return client, nil
					default:
						t.Fatalf("unexpected dial: %s", addr)
						return nil, nil
					}
				},
				tlsConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			})
			var codes []string
			for _, step := range result.Steps {
				codes = append(codes, step.Code)
				if (step.ID == "https" || step.ID == "proxy") && step.HTTPStatus != tc.status {
					t.Fatalf("%s status = %d, want %d", step.ID, step.HTTPStatus, tc.status)
				}
			}
			if result.Route != tc.route || !slices.Equal(codes, tc.codes) {
				t.Fatalf("route %q, steps %v; want %q, %v", result.Route, codes, tc.route, tc.codes)
			}
		})
	}
}

func TestDiscordClientRouteUnavailableStopsBeforeNetwork(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code string
	}{
		{ErrDiscordNotRunning, "discord_not_running"},
		{ErrDiscordUnsupported, "discord_unsupported"},
	} {
		result := CheckDiscordClient(context.Background(), DiscordAPI, func(context.Context, string) (ProxyRoute, error) {
			return ProxyRoute{}, tc.err
		})
		if result.Route != RouteUnknown || len(result.Steps) != 1 || result.Steps[0].Code != tc.code {
			t.Fatalf("Discord route result: %+v", result)
		}
	}
}

func TestInstagramProbeUsesBrowserRoute(t *testing.T) {
	for _, tt := range []struct {
		name, proxy, route, lastStep string
		proxyDialFails, routeFails   bool
	}{
		{name: "PAC DIRECT", route: RouteDirect, lastStep: "tcp_error"},
		{name: "PAC PROXY", proxy: "proxy", route: RouteEvasionProxy, lastStep: "https_ok"},
		{name: "proxy unreachable", proxy: "proxy", route: RouteDirectFallback, proxyDialFails: true, lastStep: "tcp_error"},
		{name: "PAC unavailable", route: RouteUnknown, routeFails: true, lastStep: "route_error"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
			defer server.Close()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			endpoint := InstagramWeb
			endpoint.Host = "example.com"
			result := check(context.Background(), endpoint, probeNetwork{
				route: func(_ context.Context, target string) (ProxyRoute, error) {
					if target != "https://example.com/" {
						t.Errorf("incorrect PAC input: %s", target)
					}
					if tt.routeFails {
						return ProxyRoute{}, errors.New("PAC unavailable")
					}
					return ProxyRoute{Kind: RouteEvasionProxy, Address: tt.proxy}, nil
				},
				lookup: func(context.Context, string) ([]net.IPAddr, error) {
					if tt.route == RouteEvasionProxy || tt.routeFails {
						t.Error("probe attempted local DNS on a non-direct route")
					}
					return nil, nil
				},
				dial: func(_ context.Context, _, address string) (net.Conn, error) {
					if address == "proxy" && !tt.proxyDialFails {
						client, pipe := net.Pipe()
						go func() {
							defer pipe.Close()
							upstream, err := net.Dial("tcp", server.Listener.Addr().String())
							if err != nil {
								return
							}
							defer upstream.Close()
							reader := bufio.NewReader(pipe)
							req, err := http.ReadRequest(reader)
							if err != nil || req.Method != "CONNECT" || req.Host != "example.com:443" {
								return
							}
							_, _ = io.WriteString(pipe, "HTTP/1.1 200 Connection Established\r\n\r\n")
							go func() { _, _ = io.Copy(upstream, reader) }()
							_, _ = io.Copy(pipe, upstream)
						}()
						return client, nil
					}
					return nil, errors.New("address unreachable")
				},
				tlsConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			})
			if result.Route != tt.route || len(result.Steps) == 0 || result.Steps[len(result.Steps)-1].Code != tt.lastStep {
				t.Fatalf("unexpected probe: %+v", result)
			}
		})
	}
}

func TestInstagramProbeReportsCONNECTFailure(t *testing.T) {
	testBrowserProbeReportsCONNECTFailure(t, InstagramWeb)
}

func TestThreadsProbeReportsCONNECTFailure(t *testing.T) {
	testBrowserProbeReportsCONNECTFailure(t, ThreadsWeb)
}

func testBrowserProbeReportsCONNECTFailure(t *testing.T, endpoint Endpoint) {
	t.Helper()
	for _, tc := range []struct {
		name, response, code string
		status               int
		timeout              bool
	}{
		{name: "bad gateway", response: "HTTP/1.1 502 private-host.example\r\nContent-Length: 20\r\n\r\nprivate-host.example", code: "proxy_refused", status: 502},
		{name: "authentication required", response: "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n", code: "proxy_refused", status: 407},
		{name: "EOF", code: "proxy_eof"},
		{name: "incomplete headers", response: "HTTP/1.1 502 Bad Gateway\r\n", code: "proxy_eof"},
		{name: "timeout", code: "proxy_timeout", timeout: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := check(context.Background(), endpoint, probeNetwork{
				route: func(context.Context, string) (ProxyRoute, error) {
					return ProxyRoute{Kind: RouteEvasionProxy, Address: "proxy"}, nil
				},
				lookup: func(context.Context, string) ([]net.IPAddr, error) {
					t.Error("attempted direct fallback after CONNECT failure")
					return nil, errors.New("unexpected lookup")
				},
				dial: func(_ context.Context, _, address string) (net.Conn, error) {
					if address != "proxy" {
						t.Errorf("dialed %s instead of proxy", address)
						return nil, errors.New("unexpected dial")
					}
					client, server := net.Pipe()
					go func() {
						defer server.Close()
						if _, err := http.ReadRequest(bufio.NewReader(server)); err == nil {
							_, _ = io.WriteString(server, tc.response)
						}
					}()
					if tc.timeout {
						return connectReadTimeout{client}, nil
					}
					return client, nil
				},
			})
			if result.Route != RouteEvasionProxy || result.Status != "fail" || len(result.Steps) != 2 {
				t.Fatalf("unexpected result: %+v", result)
			}
			step := result.Steps[1]
			if step.ID != "proxy" || step.Code != tc.code || step.HTTPStatus != tc.status ||
				strings.Contains(step.Detail, "private-host") || result.Summary != step.Detail {
				t.Fatalf("unexpected CONNECT diagnostic: %+v", result)
			}
		})
	}
}

type connectReadTimeout struct{ net.Conn }

func (connectReadTimeout) Read([]byte) (int, error) { return 0, os.ErrDeadlineExceeded }

func TestInstagramProbeReportsTimeoutWhenDeadlineClosesProxy(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	client, server := net.Pipe()
	defer server.Close()
	request := make(chan error, 1)
	go func() {
		_, err := http.ReadRequest(bufio.NewReader(server))
		request <- err
	}()
	result := check(ctx, InstagramWeb, probeNetwork{
		route: func(context.Context, string) (ProxyRoute, error) {
			return ProxyRoute{Kind: RouteEvasionProxy, Address: "proxy"}, nil
		},
		dial: func(context.Context, string, string) (net.Conn, error) {
			return connectWithoutSocketDeadline{client}, nil
		},
	})
	if err := <-request; err != nil {
		t.Fatalf("proxy did not receive CONNECT: %v", err)
	}
	if len(result.Steps) != 2 || result.Steps[1].Code != "proxy_timeout" || result.Steps[1].HTTPStatus != 0 {
		t.Fatalf("expected CONNECT timeout without a response: %+v", result)
	}
}

type connectWithoutSocketDeadline struct{ net.Conn }

func (connectWithoutSocketDeadline) SetDeadline(time.Time) error { return nil }
