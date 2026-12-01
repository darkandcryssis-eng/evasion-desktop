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
