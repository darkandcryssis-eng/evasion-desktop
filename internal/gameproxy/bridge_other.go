//go:build !windows

package gameproxy

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/fitting-1c/evasion/internal/capture"
)

var errWindows = errors.New("игровой маршрут доступен только в Windows")

type Owner interface {
	Owns(string, uint16) bool
	OwnsCurrent(string, uint16) bool
}
type Options struct {
	Proxy    string
	TCP, UDP bool
	Owner    Owner
	Observe  func(capture.Packet)
	Opened   func(bool)
	Error    func()
	// Route ограничивает канал адресами назначения; nil — все адреса.
	Route func(netip.Addr) bool
	// ClassifyUDP ограничивает UDP-потоки по протоколу/потоку, а не только по порту.
	ClassifyUDP func(local, remote netip.AddrPort, payload []byte) bool
	// ListenUDP заменяет SOCKS-прокси для UDP: сокет открывается прямо в туннеле.
	ListenUDP func(ipv6 bool) (net.PacketConn, error)
	// Filter сужает перехват до нужных пакетов (язык WinDivert); пустой — весь
	// исходящий TCP и UDP.
	Filter   string
	UDPPorts func() []uint16
	// Priority — приоритет перехвата WinDivert; нулевой — 200 (раньше игрового
	// фильтра).
	Priority int16
}
type Bridge struct{}

func Start(context.Context, Options) (*Bridge, error) { return nil, errWindows }
func (*Bridge) Close()                                {}
func (*Bridge) Done() <-chan struct{}                 { return nil }
func (*Bridge) Err() error                            { return errWindows }
