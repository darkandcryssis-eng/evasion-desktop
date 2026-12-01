package netcheck

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"time"
)

const (
	RouteDirect         = "direct"
	RouteEvasionProxy   = "evasion_proxy"
	RouteSystemProxy    = "system_proxy"
	RouteDirectFallback = "direct_fallback"
	RouteUnknown        = "unknown"
)

var (
	ErrDiscordNotRunning  = errors.New("Discord.exe is not running")
	ErrDiscordUnsupported = errors.New("Discord.exe route detection is not supported")
)

type ProxyRoute struct {
	Kind, Address, Scheme string
}

type proxyConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *proxyConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func connectProxy(ctx context.Context, conn net.Conn, target string) (net.Conn, int, error) {
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	wrapped := &proxyConn{Conn: conn, reader: bufio.NewReader(conn)}
	_, err := io.WriteString(conn, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
	var status int
	if err == nil {
		var resp *http.Response
		resp, err = http.ReadResponse(wrapped.reader, &http.Request{Method: http.MethodConnect})
		if err == nil {
			status = resp.StatusCode
			if status != http.StatusOK {
				err = errors.New("proxy CONNECT failed")
			}
		}
	}
	if err != nil {
		_ = conn.Close()
		return nil, status, err
	}
	_ = conn.SetDeadline(time.Time{})
	return wrapped, status, nil
}
