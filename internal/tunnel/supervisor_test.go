package tunnel

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

type fixtureDialer struct{ address string }

func (d fixtureDialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, d.address)
}

func TestProbeHTTPSRequiresResponseBody(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
		body string
		want bool
	}{
		{"payload", http.StatusOK, "test payload", true},
		{"no data after TLS", http.StatusOK, "", false},
		{"server refusal", http.StatusForbidden, "denied", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.code)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			roots := x509.NewCertPool()
			roots.AddCert(srv.Certificate())
			ready := false
			n, err := probeHTTPS(t.Context(), fixtureDialer{srv.Listener.Addr().String()}, srv.URL, roots, func() { ready = true })
			if !ready || (err == nil) != tc.want || tc.want && n != int64(len(tc.body)) {
				t.Fatalf("transport=%v, bytes=%d, err=%v", ready, n, err)
			}
		})
	}
}
