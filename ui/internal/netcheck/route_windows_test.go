//go:build windows

package netcheck

import (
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
