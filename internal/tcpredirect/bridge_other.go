//go:build !windows

package tcpredirect

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
)

const (
	RedirectFilter   = "outbound and tcp and (tcp.DstPort == 443 or tcp.DstPort == 80) and not loopback and not impostor"
	DNSObserveFilter = "inbound and udp and udp.SrcPort == 53 and not loopback"
)

type BridgeOptions struct {
	Domains    *DomainTable
	DialTunnel func(ctx context.Context, host string, remote netip.AddrPort) (net.Conn, error)
	DialDirect func(ctx context.Context, remote netip.AddrPort) (net.Conn, error)
	OnFlow     func(sni string, tunneled bool)
	Priority   int16
	Logger     *slog.Logger
}

type Bridge struct{}

func Start(context.Context, BridgeOptions) (*Bridge, error) {
	return nil, errors.New("tcpredirect: WinDivert transparent redirect is only supported on Windows")
}

func (*Bridge) Active() bool { return false }
func (*Bridge) Close()       {}
