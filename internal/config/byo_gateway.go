package config

import (
	"fmt"
	"net/netip"
)

type BYOGateway struct {
	Enabled  bool   `json:"enabled"`
	Type     string `json:"type"`
	Endpoint string `json:"endpoint"`
}

func (g BYOGateway) validate() error {
	if !g.Enabled {
		return nil
	}
	switch g.Type {
	case "socks5", "xray", "hysteria2", "amneziawg":
	default:
		return fmt.Errorf("config: byo_gateway.type: ожидается socks5, xray, hysteria2 или amneziawg")
	}
	ep, err := netip.ParseAddrPort(g.Endpoint)
	if err != nil || ep.Port() == 0 || !ep.Addr().Unmap().IsLoopback() || ep.Addr().Zone() != "" {
		return fmt.Errorf("config: byo_gateway.endpoint: ожидается IP-адрес loopback с портом")
	}
	return nil
}
