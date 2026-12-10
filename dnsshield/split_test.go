package dnsshield

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

type recordConn struct {
	net.Conn
	mu     *sync.Mutex
	writes *[][]byte
}

func (c recordConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	*c.writes = append(*c.writes, append([]byte(nil), p...))
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func TestSplitDialCutsClientHelloInsideSNI(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	var mu sync.Mutex
	var writes [][]byte
	base := func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return recordConn{Conn: c, mu: &mu, writes: &writes}, nil
	}
	raw, err := SplitDial(base)(t.Context(), "tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	c := tls.Client(raw, &tls.Config{ServerName: "dns.google", InsecureSkipVerify: true}) //nolint:gosec // local test server
	if err := c.HandshakeContext(t.Context()); err != nil {
		t.Fatalf("handshake through split conn: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(writes) < 2 || writes[0][0] != 0x16 {
		t.Fatalf("ClientHello not split: %d writes", len(writes))
	}
	if string(writes[0][len(writes[0])-5:]) != "dns.g" {
		t.Fatalf("cut not inside SNI: first segment ends %q", writes[0][len(writes[0])-5:])
	}
}

func TestSplitPointWithoutKnownName(t *testing.T) {
	if got := splitPoint([]byte{0x16, 3, 1, 0, 10, 1, 0, 0}); got != 6 {
		t.Fatalf("splitPoint = %d, want 6", got)
	}
	if got := splitPoint([]byte("GET / HTTP/1.1")); got != 0 {
		t.Fatalf("non-TLS splitPoint = %d", got)
	}
}
