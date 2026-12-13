package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/fitting-1c/evasion/internal/discordproxy"
	"golang.org/x/net/proxy"
)

const foreignProxyTimeout = 5 * time.Second

type windowsProxyEndpoint struct {
	scheme, address string
}

func parseWindowsProxyServer(value string) (windowsProxyEndpoint, bool) {
	var best windowsProxyEndpoint
	var priority int
	for entry := range strings.SplitSeq(value, ";") {
		scheme, rank := "http", 3
		if key, endpoint, found := strings.Cut(entry, "="); found {
			entry = endpoint
			switch strings.ToLower(strings.TrimSpace(key)) {
			case "https":
				rank = 3
			case "http":
				rank = 1
			case "socks", "socks5":
				scheme, rank = "socks5", 2
			default:
				continue
			}
		}
		if rank <= priority {
			continue
		}
		entry = strings.TrimSpace(entry)
		if !strings.Contains(entry, "://") {
			entry = scheme + "://" + entry
		}
		u, err := url.Parse(entry)
		if err != nil || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			continue
		}
		switch u.Scheme {
		case "http", "https", "socks5":
			scheme = u.Scheme
		case "socks":
			scheme = "socks5"
		default:
			continue
		}
		port, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || port == 0 || u.Hostname() == "" {
			continue
		}
		best, priority = windowsProxyEndpoint{scheme, u.Host}, rank
	}
	return best, priority != 0
}

func (p windowsProxyEndpoint) dial(ctx context.Context, network, target string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, foreignProxyTimeout)
	defer cancel()
	dialer := &net.Dialer{KeepAlive: 30 * time.Second}
	if p.scheme == "socks5" {
		socks, err := proxy.SOCKS5("tcp", p.address, nil, dialer)
		if err != nil {
			return nil, err
		}
		conn, err := socks.(proxy.ContextDialer).DialContext(ctx, network, target)
		if err != nil {
			return nil, err
		}
		return &foreignDiscordConn{Conn: conn}, nil
	}
	conn, err := dialer.DialContext(ctx, "tcp", p.address)
	if err != nil {
		return nil, err
	}
	raw := conn
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	if p.scheme == "https" {
		host, _, _ := net.SplitHostPort(p.address)
		conn = tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Host: target}, Host: target}
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	reader := bufio.NewReader(conn)
	res, err := http.ReadResponse(reader, req)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("CONNECT: HTTP %d", res.StatusCode)
	}
	if !stop() {
		return nil, ctx.Err()
	}
	return &foreignDiscordConn{Conn: conn, reader: reader}, nil
}

type foreignDiscordConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *foreignDiscordConn) Read(p []byte) (int, error) {
	if c.reader != nil {
		return c.reader.Read(p)
	}
	return c.Conn.Read(p)
}

func isForeignDiscordConn(c net.Conn) bool {
	_, ok := c.(*foreignDiscordConn)
	return ok
}

type discordForeignProxy struct {
	endpoint atomic.Pointer[windowsProxyEndpoint]
}

func (p *discordForeignProxy) update(v proxyVPN) {
	if endpoint, ok := parseWindowsProxyServer(v.manual); ok {
		p.endpoint.Store(&endpoint)
	} else {
		p.endpoint.Store(nil)
	}
}

func (p *discordForeignProxy) dial(fallback discordproxy.DialContextFunc) discordproxy.DialContextFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if p != nil {
			if endpoint := p.endpoint.Load(); endpoint != nil {
				conn, err := endpoint.dial(ctx, network, address)
				if err == nil {
					return conn, nil
				}
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
			}
		}
		return fallback(ctx, network, address)
	}
}
