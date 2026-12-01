//go:build windows

package netcheck

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWindowsEvaluatesPACForInstagram(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
		_, _ = io.WriteString(w, `function FindProxyForURL(url, host) {
			if (shExpMatch(url, "https://*") && dnsDomainIs(host, ".instagram.com")) {
				return "PROXY 127.0.0.1:17657; DIRECT";
			}
			return "DIRECT";
		}`)
	}))
	defer server.Close()
	for target, want := range map[string]string{"https://www.instagram.com/": warpProxy, "https://example.com/": ""} {
		got, err := winHTTPProxyForURL(server.URL+"/proxy.pac", target)
		if got != want || err != nil {
			t.Fatalf("PAC result for %s: got %q, %v; want %q", target, got, err, want)
		}
	}
}

func TestWindowsAutodetectDoesNotAssumeDirect(t *testing.T) {
	for _, tt := range []struct {
		name       string
		autoDetect bool
		proxy      string
		err        error
		wantErr    error
	}{
		{name: "disabled"},
		{name: "no WPAD server", autoDetect: true, err: winHTTPAutoDetectionFailed},
		{name: "WPAD timeout", autoDetect: true, err: context.DeadlineExceeded, wantErr: context.DeadlineExceeded},
		{name: "WPAD Evasion proxy", autoDetect: true, proxy: warpProxy},
		{name: "unsupported WPAD proxy", autoDetect: true, err: errUnknownRoute, wantErr: errUnknownRoute},
	} {
		t.Run(tt.name, func(t *testing.T) {
			const target = "https://www.instagram.com/"
			called := false
			got, err := defaultBrowserRoute(context.Background(), target, tt.autoDetect, func(_ context.Context, pac, url string) (string, error) {
				called = true
				if pac != "" || url != target {
					t.Fatalf("unexpected WPAD input: %q, %q", pac, url)
				}
				return tt.proxy, tt.err
			})
			if called != tt.autoDetect || got != tt.proxy || !errors.Is(err, tt.wantErr) {
				t.Fatalf("WPAD result: called=%v, route=%q, error=%v", called, got, err)
			}
		})
	}
}

func TestWindowsSystemProxyForDiscord(t *testing.T) {
	const target = "https://discord.com/api/v10/gateway"
	for _, tc := range []struct {
		name, raw, address, scheme string
		config                     windowsProxyConfig
		err, wantErr               error
	}{
		{name: "direct"},
		{name: "manual", config: windowsProxyConfig{manual: "http=example.com:8080;https=proxy.example.com:3128"}, address: "proxy.example.com:3128", scheme: "http"},
		{name: "manual bypass", config: windowsProxyConfig{manual: "proxy.example.com:3128", bypass: "<local>;https://discord.com:443"}},
		{name: "PAC proxy", config: windowsProxyConfig{pac: "https://example.com/proxy.pac"}, raw: "proxy.example.com:3128;DIRECT", address: "proxy.example.com:3128", scheme: "http"},
		{name: "PAC direct", config: windowsProxyConfig{pac: "https://example.com/proxy.pac", manual: "proxy.example.com"}},
		{name: "PAC failure", config: windowsProxyConfig{pac: "https://example.com/proxy.pac", manual: "proxy.example.com"}, err: context.DeadlineExceeded, wantErr: context.DeadlineExceeded},
		{name: "WPAD HTTPS proxy", config: windowsProxyConfig{autoDetect: true}, raw: "HTTPS proxy.example.com", address: "proxy.example.com:443", scheme: "https"},
		{name: "WPAD not found with manual proxy", config: windowsProxyConfig{autoDetect: true, manual: "proxy.example.com"}, err: winHTTPAutoDetectionFailed, address: "proxy.example.com:80", scheme: "http"},
		{name: "WPAD timeout", config: windowsProxyConfig{autoDetect: true}, err: context.DeadlineExceeded, wantErr: context.DeadlineExceeded},
		{name: "unsupported proxy", config: windowsProxyConfig{manual: "socks=proxy.example.com"}, wantErr: errUnknownRoute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			route, err := windowsSystemProxy(context.Background(), target, tc.config, func(_ context.Context, pac, url string) (string, error) {
				called = true
				if pac != tc.config.pac || url != target {
					t.Fatalf("unexpected resolver input: %q %q", pac, url)
				}
				return tc.raw, tc.err
			})
			wantKind := ""
			if tc.address != "" {
				wantKind = RouteSystemProxy
			}
			if route != (ProxyRoute{Kind: wantKind, Address: tc.address, Scheme: tc.scheme}) ||
				!errors.Is(err, tc.wantErr) || called != (tc.config.pac != "" || tc.config.autoDetect) {
				t.Fatalf("route: %+v, error: %v, resolved PAC/WPAD: %v", route, err, called)
			}
		})
	}
}

func TestWindowsSystemProxyFallsBackFromMissingWPADToPAC(t *testing.T) {
	const target = "https://discord.com/api/v10/gateway"
	const pacURL = "https://example.com/proxy.pac"
	var sources []string
	got, err := windowsSystemProxy(context.Background(), target, windowsProxyConfig{autoDetect: true, pac: pacURL}, func(_ context.Context, pac, _ string) (string, error) {
		sources = append(sources, pac)
		if pac == "" {
			return "", winHTTPAutoDetectionFailed
		}
		return "proxy.example.com:8080", nil
	})
	if err != nil || got.Address != "proxy.example.com:8080" || len(sources) != 2 || sources[0] != "" || sources[1] != pacURL {
		t.Fatalf("sources: %q, route: %+v, error: %v", sources, got, err)
	}
}

func TestWindowsEvaluatesPACForDiscord(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
		_, _ = io.WriteString(w, `function FindProxyForURL(url, host) {
			if (host === "discord.com") return "PROXY proxy.example.com:8080";
			return "DIRECT";
		}`)
	}))
	defer server.Close()
	raw, err := winHTTPRawProxyForURL(server.URL+"/proxy.pac", "https://discord.com/api/v10/gateway")
	if err != nil {
		t.Fatal(err)
	}
	route, err := parseSystemProxy(raw, "http")
	if err != nil || route != (ProxyRoute{Kind: RouteSystemProxy, Address: "proxy.example.com:8080", Scheme: "http"}) {
		t.Fatalf("route: %+v, error: %v", route, err)
	}
}
