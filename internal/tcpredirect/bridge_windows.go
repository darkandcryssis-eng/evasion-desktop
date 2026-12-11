//go:build windows

package tcpredirect

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/packet"
	"github.com/fitting-1c/evasion/internal/windivert"
)

const (
	// RedirectFilter intercepts only outbound IPv4/IPv6 HTTPS/HTTP TCP packets
	// destined off-box (never loopback, never our own impostor injections).
	RedirectFilter = "outbound and tcp and (tcp.DstPort == 443 or tcp.DstPort == 80) and not loopback and not impostor"

	// DNSObserveFilter is a passive SNIFF-only copy of inbound UDP/53 DNS answers
	// so newly resolved reserve subdomains (including IP-blocked CDNs) enter
	// DomainTable before the very first TCP SYN arrives.
	DNSObserveFilter = "inbound and udp and udp.SrcPort == 53 and not loopback"

	defaultBridgePriority int16 = 150
	maxBridgeFlows              = 4096
	closedFlowGrace             = 5 * time.Second
	idleFlowTTL                 = 2 * time.Minute
)

// BridgeOptions configures the Windows WinDivert <-> gVisor transparent redirect.
type BridgeOptions struct {
	Domains    *DomainTable
	DialTunnel func(ctx context.Context, host string, remote netip.AddrPort) (net.Conn, error)
	DialDirect func(ctx context.Context, remote netip.AddrPort) (net.Conn, error)
	OnFlow     func(sni string, tunneled bool)
	Priority   int16
	Logger     *slog.Logger
}

type flowKey struct {
	local  netip.AddrPort
	remote netip.AddrPort
}

type flowBinding struct {
	address windivert.Address
	seq     uint32
	last    time.Time
	closed  bool
}

// Bridge connects WinDivert outbound HTTPS/HTTP packets for active reserve IPs
// to the in-process gVisor Netstack without touching Windows PAC / WinINET.
type Bridge struct {
	ctx        context.Context
	cancel     context.CancelFunc
	domains    *DomainTable
	selfPorts  *selfPortTracker
	ns         *Netstack
	handle     *windivert.Handle
	dnsHandle  *windivert.Handle
	log        *slog.Logger
	mu         sync.Mutex
	sendMu     sync.Mutex
	flows      map[flowKey]*flowBinding
	done       chan struct{}
	outputDone chan struct{}
	dnsDone    chan struct{}
	closeOnce  sync.Once
}

// Start opens the WinDivert redirect handle, passive DNS answer observer, and
// gVisor Netstack. Non-reserve traffic passes through untouched with O(1) cost.
func Start(parent context.Context, opts BridgeOptions) (*Bridge, error) {
	if opts.Domains == nil {
		return nil, errors.New("tcpredirect: Domains is required")
	}
	if opts.DialTunnel == nil {
		return nil, errors.New("tcpredirect: DialTunnel is required")
	}
	priority := opts.Priority
	if priority == 0 {
		priority = defaultBridgePriority
	}

	ctx, cancel := context.WithCancel(parent)
	selfPorts := newSelfPortTracker()

	directDial := opts.DialDirect
	if directDial == nil {
		base := &net.Dialer{Timeout: netstackDialTimeout, KeepAlive: 30 * time.Second}
		directDial = func(dctx context.Context, remote netip.AddrPort) (net.Conn, error) {
			return base.DialContext(dctx, "tcp", remote.String())
		}
	}
	wrappedDirect := func(dctx context.Context, remote netip.AddrPort) (net.Conn, error) {
		conn, err := directDial(dctx, remote)
		if err == nil {
			if ta, ok := conn.LocalAddr().(*net.TCPAddr); ok && ta != nil && ta.Port > 0 {
				port := uint16(ta.Port)
				selfPorts.Register(port)
				return &trackedSelfConn{Conn: conn, onClose: func() { selfPorts.Unregister(port) }}, nil
			}
		}
		return conn, err
	}

	b := &Bridge{
		ctx:        ctx,
		cancel:     cancel,
		domains:    opts.Domains,
		selfPorts:  selfPorts,
		log:        opts.Logger,
		flows:      make(map[flowKey]*flowBinding, 128),
		done:       make(chan struct{}),
		outputDone: make(chan struct{}),
		dnsDone:    make(chan struct{}),
	}

	ns, err := NewNetstack(ctx, StackOptions{
		Domains:    opts.Domains,
		DialTunnel: opts.DialTunnel,
		DialDirect: wrappedDirect,
		OnFlow:     opts.OnFlow,
		OnFlowClosed: func(local, remote netip.AddrPort) {
			b.markFlowClosed(flowKey{local: local, remote: remote})
		},
		Logger: opts.Logger,
	})
	if err != nil {
		cancel()
		return nil, err
	}
	b.ns = ns

	h, err := windivert.OpenScopedPriority(RedirectFilter, priority)
	if err != nil {
		ns.Close()
		cancel()
		return nil, err
	}
	b.handle = h

	// Optional passive SNIFF observer of inbound UDP/53 answers. Failure here is
	// non-fatal: DomainTable still learns IPs via dnsshield and ClientHello SNI.
	if dh, derr := windivert.Observe(DNSObserveFilter); derr == nil {
		b.dnsHandle = dh
		go b.observeDNS()
	} else {
		close(b.dnsDone)
	}

	go b.output()
	go b.receive()
	return b, nil
}

// Active reports whether the bridge is running (WinDivert handle open).
func (b *Bridge) Active() bool {
	return b != nil && b.ctx.Err() == nil
}

func (b *Bridge) send(p capture.Packet) {
	b.sendMu.Lock()
	_ = b.handle.Send(p)
	b.sendMu.Unlock()
}

func (b *Bridge) markFlowClosed(k flowKey) {
	b.mu.Lock()
	if v := b.flows[k]; v != nil {
		v.closed = true
		v.last = time.Now()
	}
	b.mu.Unlock()
}

func (b *Bridge) receive() {
	defer close(b.done)
	for {
		p, err := b.handle.Recv()
		if err != nil {
			return
		}
		// Fast path: when no reserve domains are active and no active redirected
		// flows remain, immediately pass packets untouched without dissection.
		if !b.domains.Active() {
			b.mu.Lock()
			empty := len(b.flows) == 0
			b.mu.Unlock()
			if empty {
				b.send(p)
				continue
			}
		}

		d, err := packet.Dissect(p.Data)
		if err != nil || d.Fragment || d.Truncated || d.Protocol != packet.ProtoTCP {
			b.send(p)
			continue
		}
		k, ok := extractFlowKey(d, p.Data)
		if !ok {
			b.send(p)
			continue
		}
		th, ok := d.TCP(p.Data)
		if !ok {
			b.send(p)
			continue
		}

		b.mu.Lock()
		v := b.flows[k]
		b.mu.Unlock()

		flags := th.Flags()
		isSyn := flags&(packet.FlagSYN|packet.FlagACK) == packet.FlagSYN

		if isSyn {
			// Check whether this SYN targets an active reserve IP and does not
			// originate from our own process (anti-loop).
			wantRedirect := isPublicIP(k.remote.Addr()) &&
				b.domains.CandidateIP(k.remote.Addr()) &&
				!b.selfPorts.IsOwnPort(k.local.Port(), k.remote.Addr().Is6())

			if v != nil && (!wantRedirect || th.Seq() != v.seq) {
				b.mu.Lock()
				delete(b.flows, k)
				b.mu.Unlock()
				v = nil
			}
			if !wantRedirect {
				b.send(p)
				continue
			}
		} else if v == nil {
			b.send(p)
			continue
		}

		if b.ctx.Err() != nil {
			b.send(p)
			continue
		}

		addr, hasAddr := p.Reinject.(windivert.Address)
		if !hasAddr {
			b.send(p)
			continue
		}

		now := time.Now()
		b.mu.Lock()
		if v == nil {
			b.pruneFlowsLocked(now)
			if len(b.flows) >= maxBridgeFlows {
				b.mu.Unlock()
				b.send(p)
				continue
			}
			v = &flowBinding{address: addr, seq: th.Seq(), last: now}
			b.flows[k] = v
		} else {
			v.last = now
			if flags&packet.FlagRST != 0 {
				v.closed = true
			}
		}
		b.mu.Unlock()

		b.ns.InjectOutbound(p.Data)
	}
}

func (b *Bridge) output() {
	defer close(b.outputDone)
	for {
		data, ok := b.ns.ReadInbound(b.ctx)
		if !ok {
			return
		}
		d, err := packet.Dissect(data)
		if err != nil || d.Protocol != packet.ProtoTCP {
			continue
		}
		rev, ok := extractFlowKey(d, data)
		if !ok {
			continue
		}
		k := flowKey{local: rev.remote, remote: rev.local}

		b.mu.Lock()
		v := b.flows[k]
		var address windivert.Address
		if v != nil {
			address = v.address
			v.last = time.Now()
		}
		b.mu.Unlock()
		if v == nil {
			continue
		}

		// Flip direction to Inbound, mark Impostor + checksums valid for WinDivert.
		address[10] &^= 2
		address[10] |= (1 << 5) | (1 << 6) | (1 << 7)
		d.RecomputeChecksums(data)
		b.send(capture.Packet{Data: data, Dir: core.DirectionInbound, Reinject: address})
	}
}

func (b *Bridge) observeDNS() {
	defer close(b.dnsDone)
	for b.ctx.Err() == nil {
		p, err := b.dnsHandle.Recv()
		if err != nil {
			return
		}
		d, err := packet.Dissect(p.Data)
		if err != nil || d.Truncated || d.Fragment || d.Protocol != packet.ProtoUDP {
			continue
		}
		payload, ok := d.Payload(p.Data)
		if !ok || len(payload) < 12 {
			continue
		}
		b.domains.ObserveDNSResponse(payload)
	}
}

func (b *Bridge) pruneFlowsLocked(now time.Time) {
	for k, v := range b.flows {
		if (v.closed && now.Sub(v.last) > closedFlowGrace) || now.Sub(v.last) > idleFlowTTL {
			delete(b.flows, k)
		}
	}
}

// Close cleanly tears down WinDivert handles, gVisor netstack, and goroutines.
func (b *Bridge) Close() {
	if b == nil {
		return
	}
	b.closeOnce.Do(func() {
		b.cancel()
		if b.dnsHandle != nil {
			_ = b.dnsHandle.Close()
		}
		closed := false
		if b.handle.ShutdownReceive() != nil {
			_ = b.handle.Close()
			closed = true
		}
		select {
		case <-b.done:
		case <-time.After(3 * time.Second):
			if !closed {
				_ = b.handle.Close()
				closed = true
			}
			<-b.done
		}
		b.ns.Close()
		<-b.outputDone
		<-b.dnsDone
		if !closed {
			_ = b.handle.Close()
		}
	})
}

func extractFlowKey(d packet.Dissection, data []byte) (flowKey, bool) {
	var src, dst netip.Addr
	switch d.Version {
	case packet.Version4:
		h, ok := d.IPv4(data)
		if !ok {
			return flowKey{}, false
		}
		src, _ = netip.AddrFromSlice(h.Src())
		dst, _ = netip.AddrFromSlice(h.Dst())
	case packet.Version6:
		h, ok := d.IPv6(data)
		if !ok {
			return flowKey{}, false
		}
		src, _ = netip.AddrFromSlice(h.Src())
		dst, _ = netip.AddrFromSlice(h.Dst())
	default:
		return flowKey{}, false
	}
	if !src.IsValid() || !dst.IsValid() || d.L4Off+4 > len(data) {
		return flowKey{}, false
	}
	sport := binary.BigEndian.Uint16(data[d.L4Off : d.L4Off+2])
	dport := binary.BigEndian.Uint16(data[d.L4Off+2 : d.L4Off+4])
	return flowKey{
		local:  netip.AddrPortFrom(src.Unmap(), sport),
		remote: netip.AddrPortFrom(dst.Unmap(), dport),
	}, true
}

type trackedSelfConn struct {
	net.Conn
	once    sync.Once
	onClose func()
}

func (c *trackedSelfConn) Close() error {
	c.once.Do(c.onClose)
	return c.Conn.Close()
}
