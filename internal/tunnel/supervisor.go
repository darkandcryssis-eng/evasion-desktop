package tunnel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"
)

type TunnelDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

type ServiceProbe uint8

const (
	ServiceNone ServiceProbe = iota
	ServiceUDP
	ServiceHTTPS
)

type Supervisor struct {
	Logger *slog.Logger
	Roots  *x509.CertPool
}

const traceURL = "https://1.1.1.1/cdn-cgi/trace"

const HTTPSProbeTimeout = 10 * time.Second

// Verify checks a session with a validated account and an opened device.
// The caller owns closing any session that fails verification.
func (s Supervisor) Verify(ctx context.Context, t *Tunnel, service ServiceProbe, requireUDP bool) error {
	return s.verify(ctx, nil, t, service, requireUDP)
}

func (s Supervisor) verify(ctx, serviceParent context.Context, t *Tunnel, service ServiceProbe, requireUDP bool) error {
	stage := "registered"
	mark := func(next string, bytes int64) {
		stage = next
		if s.Logger != nil {
			s.Logger.Debug("tunnel: стадия", "stage", stage, "transport", t.Transport(), "endpoint", t.Endpoint(), "bytes", bytes)
		}
	}
	fail := func(err error) error { return fmt.Errorf("tunnel: после стадии %s: %w", stage, err) }
	mark(stage, 0)
	if err := t.WaitHandshake(ctx); err != nil {
		return fail(err)
	}
	mark("handshake", 0)
	if requireUDP || service == ServiceUDP {
		var received int64
		err := t.probeUDP(ctx, func(n int) {
			received += int64(n)
			if stage == "handshake" {
				mark("transport", int64(n))
			}
		})
		if err != nil {
			return fail(err)
		}
		if service == ServiceUDP {
			mark("service", received)
		}
	}
	if service == ServiceHTTPS {
		if serviceParent != nil {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(serviceParent, HTTPSProbeTimeout)
			defer cancel()
		}
		n, err := probeHTTPS(ctx, t, traceURL, s.Roots, func() {
			if stage == "handshake" {
				mark("transport", 0)
			}
		})
		if err != nil {
			return fail(err)
		}
		mark("service", n)
	}
	return nil
}

func probeHTTPS(ctx context.Context, dialer TunnelDialer, url string, roots *x509.CertPool, transportReady func()) (int64, error) {
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: dialer.DialContext, DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{RootCAs: roots},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if transportReady != nil {
		transportReady()
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("HTTPS: HTTP %d", resp.StatusCode)
	}
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if err == nil && n == 0 {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

func VerifyHTTPS(ctx context.Context, dialer TunnelDialer) error {
	_, err := probeHTTPS(ctx, dialer, traceURL, nil, nil)
	return err
}
