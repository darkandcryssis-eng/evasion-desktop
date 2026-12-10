package dnsshield

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
)

const ReserveProxyAddress = "127.0.0.1:17659"

// IsReserveTarget restricts the loopback DNS tunnel to the DoH/DoT bootstrap IPs.
func IsReserveTarget(address string) bool {
	switch address {
	case "1.1.1.1:443", "8.8.8.8:443", "1.1.1.1:853", "8.8.8.8:853":
		return true
	}
	return false
}

// DialReserve opens a byte stream to a DoH/DoT endpoint through the engine's
// loopback reserve. The caller still performs end-to-end TLS verification.
func DialReserve(ctx context.Context, network, address string) (net.Conn, error) {
	if !IsReserveTarget(address) {
		return nil, fmt.Errorf("DNS reserve does not serve %q", address)
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, network, ReserveProxyAddress)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	ok := false
	defer func() {
		if !ok {
			_ = conn.Close()
		}
	}()
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", address, address); err != nil {
		return nil, err
	}
	reader := bufio.NewReader(io.LimitReader(conn, 4096))
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DNS reserve: HTTP %d", resp.StatusCode)
	}
	if !stop() {
		return nil, ctx.Err()
	}
	ok = true
	return conn, nil
}
