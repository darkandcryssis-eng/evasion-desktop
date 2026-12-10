package main

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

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
