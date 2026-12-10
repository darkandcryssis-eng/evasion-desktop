package tunnel

import (
	"net"
	"time"

	"golang.org/x/net/proxy"
)

// NewGatewayDialer reaches user-managed Xray/Hysteria2/AmneziaWG egress
// through its local SOCKS5 listener. Domain resolution stays with the gateway.
func NewGatewayDialer(endpoint string) (TunnelDialer, error) {
	dialer, err := proxy.SOCKS5("tcp", endpoint, nil, &net.Dialer{Timeout: 5 * time.Second})
	if err != nil {
		return nil, err
	}
	return dialer.(proxy.ContextDialer), nil
}
