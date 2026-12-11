package tcpredirect

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/internal/packet"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	netstackNICID          = 1
	netstackMTU            = 1500
	netstackChannelDepth   = 2048
	netstackTCPWindow      = 2 << 20 // 2 MiB receive window for high-throughput video
	netstackMaxInFlight    = 2048
	netstackDialTimeout    = 10 * time.Second
	netstackHalfCloseDrain = 2 * time.Second
)

// StackOptions configures the pure-Go gVisor TCP redirect engine.
type StackOptions struct {
	Domains *DomainTable
	// DialTunnel dials an upstream connection through the active reserve tunnel
	// (WARP or BYO gateway) for a matched reserve domain.
	DialTunnel func(ctx context.Context, host string, remote netip.AddrPort) (net.Conn, error)
	// DialDirect dials directly when a shared CDN IP carries a non-reserve SNI.
	DialDirect func(ctx context.Context, remote netip.AddrPort) (net.Conn, error)
	// OnFlow optionally reports each accepted connection's SNI and whether it
	// went through the tunnel (true) or direct fallback (false).
	OnFlow func(sni string, tunneled bool)
	// OnFlowClosed optionally notifies the packet bridge when a TCP endpoint ends
	// so its NAT/binding entry can be aged out promptly.
	OnFlowClosed func(local, remote netip.AddrPort)
	Logger       *slog.Logger
}

// Netstack terminates redirected IPv4/IPv6 TCP flows inside gVisor, peeks the
// TLS ClientHello SNI without MITM, and relays bytes either through the reserve
// tunnel (matching domains) or directly (non-matching SNIs on shared IPs).
type Netstack struct {
	ctx    context.Context
	cancel context.CancelFunc
	opts   StackOptions
	stack  *stack.Stack
	link   *channel.Endpoint

	mu    sync.Mutex
	conns map[net.Conn]struct{}
	wg    sync.WaitGroup
}

// NewNetstack creates and starts the gVisor TCP netstack.
func NewNetstack(parent context.Context, opts StackOptions) (*Netstack, error) {
	if opts.Domains == nil {
		return nil, errors.New("tcpredirect: Domains table is required")
	}
	if opts.DialTunnel == nil {
		return nil, errors.New("tcpredirect: DialTunnel callback is required")
	}
	if opts.DialDirect == nil {
		dialer := &net.Dialer{Timeout: netstackDialTimeout, KeepAlive: 30 * time.Second}
		opts.DialDirect = func(ctx context.Context, remote netip.AddrPort) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", remote.String())
		}
	}

	ctx, cancel := context.WithCancel(parent)
	n := &Netstack{
		ctx:    ctx,
		cancel: cancel,
		opts:   opts,
		link:   channel.New(netstackChannelDepth, netstackMTU, ""),
		conns:  make(map[net.Conn]struct{}, 64),
	}

	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	sack := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)

	tf := tcp.NewForwarder(s, netstackTCPWindow, netstackMaxInFlight, func(r *tcp.ForwarderRequest) {
		if !n.acquireWorker() {
			r.Complete(true)
			return
		}
		go n.handleTCP(r)
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tf.HandlePacket)

	if err := s.CreateNIC(netstackNICID, n.link); err != nil {
		cancel()
		s.Close()
		return nil, errors.New("tcpredirect: failed to create gVisor NIC: " + err.String())
	}
	_ = s.SetPromiscuousMode(netstackNICID, true)
	_ = s.SetSpoofing(netstackNICID, true)
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: netstackNICID},
		{Destination: header.IPv6EmptySubnet, NIC: netstackNICID},
	})

	n.stack = s
	return n, nil
}

// InjectOutbound feeds a raw outbound IPv4 or IPv6 packet from the client host
// into gVisor. Checksums are recomputed before injection so offloaded host
// checksums are accepted cleanly by gVisor.
func (n *Netstack) InjectOutbound(raw []byte) bool {
	if len(raw) < 20 || n.ctx.Err() != nil {
		return false
	}
	cp := append([]byte(nil), raw...)
	d, err := packet.Dissect(cp)
	if err != nil || d.Truncated || d.Fragment || d.Protocol != packet.ProtoTCP {
		return false
	}
	d.RecomputeChecksums(cp)
	proto := ipv4.ProtocolNumber
	if d.Version == packet.Version6 {
		proto = ipv6.ProtocolNumber
	}
	pb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(cp)})
	n.link.InjectInbound(proto, pb)
	pb.DecRef()
	return true
}

// ReadInbound blocks until gVisor emits an inbound reply IP packet (to be
// reinjected to the host stack) or ctx is cancelled.
func (n *Netstack) ReadInbound(ctx context.Context) ([]byte, bool) {
	pb := n.link.ReadContext(ctx)
	if pb == nil {
		return nil, false
	}
	view := pb.ToView()
	data := append([]byte(nil), view.AsSlice()...)
	view.Release()
	pb.DecRef()
	return data, true
}

// Close shuts down the netstack, aborts active connections, and waits for all
// relay goroutines to finish.
func (n *Netstack) Close() {
	n.cancel()
	n.stack.Close()
	n.mu.Lock()
	conns := make([]net.Conn, 0, len(n.conns))
	for c := range n.conns {
		conns = append(conns, c)
	}
	n.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	n.wg.Wait()
	n.link.Close()
}

func (n *Netstack) acquireWorker() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.ctx.Err() != nil {
		return false
	}
	n.wg.Add(1)
	return true
}

func (n *Netstack) trackConn(c net.Conn) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.ctx.Err() != nil {
		_ = c.Close()
		return false
	}
	n.conns[c] = struct{}{}
	return true
}

func (n *Netstack) untrackConn(c net.Conn) {
	_ = c.Close()
	n.mu.Lock()
	delete(n.conns, c)
	n.mu.Unlock()
}

func (n *Netstack) handleTCP(r *tcp.ForwarderRequest) {
	defer n.wg.Done()
	id := r.ID()
	localAddr, _ := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
	remoteAddr, _ := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	local := netip.AddrPortFrom(localAddr.Unmap(), id.RemotePort)
	remote := netip.AddrPortFrom(remoteAddr.Unmap(), id.LocalPort)
	if n.opts.OnFlowClosed != nil {
		defer n.opts.OnFlowClosed(local, remote)
	}

	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)

	clientConn := gonet.NewTCPConn(&wq, ep)
	if !n.trackConn(clientConn) {
		return
	}
	defer n.untrackConn(clientConn)

	// Peek SNI / HTTP Host non-destructively so shared CDN IPs carrying
	// non-reserve domains go direct instead of being tunneled.
	peeked, sni, err := PeekClientHelloSNI(clientConn, defaultPeekTTL)
	if err != nil {
		if !errors.Is(err, io.EOF) {
			ep.Abort()
		}
		return
	}

	// Record observed SNI -> remote IP mapping to keep the IP table fresh.
	if sni != "" {
		n.opts.Domains.Observe(sni, remote.Addr(), defaultTTL)
	}

	useTunnel := false
	targetHost := sni
	if sni != "" {
		useTunnel = n.opts.Domains.MatchesDomain(sni)
	} else if fallbackHost := n.opts.Domains.HostForIP(remote.Addr()); fallbackHost != "" {
		useTunnel = true
		targetHost = fallbackHost
	}

	dialCtx, cancelDial := context.WithTimeout(n.ctx, netstackDialTimeout)
	var up net.Conn
	if useTunnel {
		up, err = n.opts.DialTunnel(dialCtx, targetHost, remote)
	} else {
		up, err = n.opts.DialDirect(dialCtx, remote)
	}
	cancelDial()

	if err != nil {
		// Abort cleanly sends TCP RST to the client for instant failover.
		ep.Abort()
		return
	}
	if !n.trackConn(up) {
		return
	}
	defer n.untrackConn(up)

	if n.opts.OnFlow != nil {
		n.opts.OnFlow(targetHost, useTunnel)
	}

	relayBidirectional(clientConn, peeked, up)
}

// relayBidirectional pumps bytes in both directions with clean TCP half-close
// (FIN) propagation and bounded drain so goroutines never hang on one-sided closes.
func relayBidirectional(rawClient *gonet.TCPConn, clientReader net.Conn, up net.Conn) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(up, clientReader)
		if cw, ok := up.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	_, _ = io.Copy(rawClient, up)
	_ = rawClient.CloseWrite()
	_ = rawClient.SetReadDeadline(time.Now().Add(netstackHalfCloseDrain))
	_ = up.SetWriteDeadline(time.Now().Add(netstackHalfCloseDrain))
	<-done
}

// TargetAddr formats host:port (or ip:port when host is empty).
func TargetAddr(host string, remote netip.AddrPort) string {
	if host != "" {
		return net.JoinHostPort(host, strconv.Itoa(int(remote.Port())))
	}
	return remote.String()
}
