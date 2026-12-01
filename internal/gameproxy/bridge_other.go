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
	// ListenUDP заменяет SOCKS-прокси для UDP: сокет открывается прямо в туннеле.
	ListenUDP func(ipv6 bool) (net.PacketConn, error)
	// Filter сужает перехват до нужных пакетов (язык WinDivert); пустой — весь
	// исходящий TCP и UDP.
	Filter string
}
type Bridge struct{}

func Start(context.Context, Options) (*Bridge, error) { return nil, errWindows }
func (*Bridge) Close()                                {}
func (*Bridge) Done() <-chan struct{}                 { return nil }
func (*Bridge) Err() error                            { return errWindows }

type Worker struct{ Endpoint string }

func StartWorker(context.Context, string, string) (*Worker, error) { return nil, errWindows }
func StartWorkerWithProbe(context.Context, string, string, string) (*Worker, error) {
	return nil, errWindows
}
func (*Worker) Close()                    {}
func (*Worker) Done() <-chan struct{}     { return nil }
func SaveProfile(string, Profile) error   { return errWindows }
func LoadProfile(string) (Profile, error) { return Profile{}, errWindows }
