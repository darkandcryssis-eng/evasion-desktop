package dnsshield

import (
	"bytes"
	"context"
	"net"
	"sync"

	"github.com/fitting-1c/evasion/internal/socketexec"
)

// SplitDial makes the first write on resolver connections (the TLS
// ClientHello) leave as two TCP segments cut inside the server name, the
// same userspace segmentation the proxy stage uses. Only the shield's own
// resolver dials are wrapped.
func SplitDial(base DialFunc) DialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := base(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = socketexec.EnableSegmentation(tc)
		}
		return &splitConn{Conn: c}, nil
	}
}

type splitConn struct {
	net.Conn
	once sync.Once
}

func (c *splitConn) Write(p []byte) (int, error) {
	first := false
	c.once.Do(func() { first = true })
	if !first {
		return c.Conn.Write(p)
	}
	cut := splitPoint(p)
	if cut <= 0 || cut >= len(p) {
		return c.Conn.Write(p)
	}
	n, err := c.Conn.Write(p[:cut])
	if err != nil {
		return n, err
	}
	m, err := c.Conn.Write(p[cut:])
	return n + m, err
}

// splitPoint cuts in the middle of the SNI host name when the ClientHello
// carries one in the first write, otherwise right after the record header.
func splitPoint(p []byte) int {
	if len(p) < 6 || p[0] != 0x16 {
		return 0
	}
	for _, name := range knownNames {
		if i := bytes.Index(p, []byte(name)); i > 0 {
			return i + len(name)/2
		}
	}
	return 5 + 1
}

var knownNames = []string{"cloudflare-dns.com", "dns.google"}
