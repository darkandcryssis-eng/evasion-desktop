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
	"testing"
)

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
				route: func(_ context.Context, target string) (string, error) {
					if target != "https://example.com/" {
						t.Errorf("incorrect PAC input: %s", target)
					}
					if tt.routeFails {
						return "", errors.New("PAC unavailable")
					}
					return tt.proxy, nil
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
