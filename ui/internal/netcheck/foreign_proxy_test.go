package netcheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestForeignProxyIsNamedInRouteFailure(t *testing.T) {
	code, text, hint := Failure("route", fmt.Errorf("browser: %w", errForeignProxy))
	if code != "route_foreign_proxy" || !strings.Contains(text, "чужой прокси") || !strings.Contains(hint, "Прокси-сервер") {
		t.Fatalf("код %q, текст %q, совет %q", code, text, hint)
	}
}

func TestForeignProxyStillChecksEvasionPath(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	network := probeNetwork{lookup: func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	}, dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}, tlsConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		route: func(context.Context, string) (ProxyRoute, error) {
			return ProxyRoute{}, fmt.Errorf("browser: %w", errForeignProxy)
		}}
	result := check(context.Background(), Endpoint{ID: InstagramWeb.ID, Host: "127.0.0.1", Path: "/"}, network)
	if result.Status != "ok" || result.Route != RouteDirect || result.ConfiguredRoute != RouteSystemProxy || !strings.Contains(result.Summary, "чужой прокси") || result.Advice != foreignProxyAdvice {
		t.Fatalf("result %+v", result)
	}
	if len(result.Steps) != 5 || result.Steps[0].Code != "route_foreign_proxy" || result.Steps[0].Status != "ok" || result.Steps[4].Code != "https_ok" {
		t.Fatalf("steps %+v", result.Steps)
	}

	server.Close()
	result = check(context.Background(), Endpoint{ID: InstagramWeb.ID, Host: "127.0.0.1", Path: "/"}, network)
	if result.Status != "fail" || result.Route != RouteDirect || result.ConfiguredRoute != RouteSystemProxy || strings.Contains(result.Summary, "Через Evasion отвечает") {
		t.Fatalf("failed Evasion path must stay a failure: %+v", result)
	}
}
