package intercept

import (
	"net"
	"net/netip"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/core"
)

// WatchProbe registers a connected TCP socket before its ClientHello is sent.
// The returned function stops tracking it and returns the strategy that was sent.
func (e *Engine) WatchProbe(conn net.Conn) func() core.StrategyID {
	local, localOK := conn.LocalAddr().(*net.TCPAddr)
	remote, remoteOK := conn.RemoteAddr().(*net.TCPAddr)
	if !localOK || !remoteOK {
		return func() core.StrategyID { return "" }
	}
	key := desyncKey{remote: netip.AddrPortFrom(remote.AddrPort().Addr().Unmap(), uint16(remote.Port)), localPort: uint16(local.Port)}
	var applied core.StrategyID
	e.probeMu.Lock()
	if e.probeApplications == nil {
		e.probeApplications = make(map[desyncKey]*core.StrategyID)
	}
	e.probeApplications[key] = &applied
	e.probeMu.Unlock()
	return func() core.StrategyID {
		e.probeMu.Lock()
		defer e.probeMu.Unlock()
		if e.probeApplications[key] == &applied {
			delete(e.probeApplications, key)
		}
		return applied
	}
}

func (e *Engine) recordProbeApplication(pkt capture.Packet, port uint16, id core.StrategyID) bool {
	key, ok := desyncKeyForPacket(pkt)
	if !ok {
		return false
	}
	key.localPort = port
	e.probeMu.Lock()
	defer e.probeMu.Unlock()
	if applied := e.probeApplications[key]; applied != nil {
		*applied = id
		return true
	}
	return false
}
