package tcpredirect

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

func buildTestClientHello(sni string) []byte {
	entry := []byte{0}
	entry = binary.BigEndian.AppendUint16(entry, uint16(len(sni)))
	entry = append(entry, sni...)
	sniList := binary.BigEndian.AppendUint16(nil, uint16(len(entry)))
	sniList = append(sniList, entry...)

	ext := binary.BigEndian.AppendUint16(nil, 0x0000) // server_name
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(sniList)))
	ext = append(ext, sniList...)

	var body []byte
	body = binary.BigEndian.AppendUint16(body, 0x0303)
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0)                   // session_id len
	body = binary.BigEndian.AppendUint16(body, 2)
	body = append(body, 0x13, 0x01) // TLS_AES_128_GCM_SHA256
	body = append(body, 1, 0)       // compression
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)

	hs := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)

	rec := []byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}
	return append(rec, hs...)
}

func TestDomainTableDNSAndSubdomainMatching(t *testing.T) {
	now := time.Now()
	tbl := NewDomainTable(func() time.Time { return now })
	if tbl.Active() {
		t.Fatal("empty table should not be active")
	}

	// Build a DNS response with CNAME -> A and AAAA for rr3.googlevideo.com
	qName := dnsmessage.MustNewName("rr3.googlevideo.com.")
	cName := dnsmessage.MustNewName("rr3.c.googlevideo.com.")
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 1, Response: true, RCode: dnsmessage.RCodeSuccess},
		Questions: []dnsmessage.Question{
			{Name: qName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
		},
		Answers: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{Name: qName, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 300},
				Body:   &dnsmessage.CNAMEResource{CNAME: cName},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: cName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 300},
				Body:   &dnsmessage.AResource{A: [4]byte{142, 250, 74, 14}},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: cName, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 300},
				Body:   &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2a00:1450:400f:80d::200e").As16()},
			},
		},
	}
	wire, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if added := tbl.ObserveDNSResponse(wire); added != 2 {
		t.Fatalf("added=%d want 2", added)
	}

	// Non-public IPs must never be tracked (anti-loop / LAN safety).
	tbl.Observe("youtube.com", netip.MustParseAddr("127.0.0.1"), 10*time.Minute)
	tbl.Observe("youtube.com", netip.MustParseAddr("192.168.1.5"), 10*time.Minute)
	tbl.Observe("youtube.com", netip.MustParseAddr("fc00::1"), 10*time.Minute)

	// Activate reserve domains AFTER DNS was observed — previously learned IPs must activate immediately!
	tbl.SetDomains([]string{"youtube.com", "googlevideo.com"})
	if !tbl.Active() {
		t.Fatal("table should be active")
	}

	v4 := netip.MustParseAddr("142.250.74.14")
	v6 := netip.MustParseAddr("2a00:1450:400f:80d::200e")
	if !tbl.CandidateIP(v4) || !tbl.CandidateIP(v6) {
		t.Fatal("expected learned v4 and v6 IPs to match active reserve")
	}
	if tbl.CandidateIP(netip.MustParseAddr("127.0.0.1")) || tbl.CandidateIP(netip.MustParseAddr("192.168.1.5")) {
		t.Fatal("private/loopback IPs must never be candidates")
	}
	if tbl.CandidateIP(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("unrelated IP should not be a candidate")
	}

	// Deactivating domains stops matching immediately.
	tbl.SetDomains(nil)
	if tbl.Active() || tbl.CandidateIP(v4) {
		t.Fatal("deactivated table must not match")
	}

	// Re-activating after TTL expiry must not match stale IP.
	tbl.SetDomains([]string{"googlevideo.com"})
	now = now.Add(maxIPTTL + time.Minute)
	if tbl.CandidateIP(v4) {
		t.Fatal("expired IP should not match")
	}
}

func TestPeekClientHelloSNIAndHTTP(t *testing.T) {
	hello := buildTestClientHello("www.youtube.com")
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		// Send in two chunks to verify partial-read reassembly
		_, _ = c1.Write(hello[:12])
		time.Sleep(10 * time.Millisecond)
		_, _ = c1.Write(hello[12:])
	}()

	peeked, sni, err := PeekClientHelloSNI(c2, time.Second)
	if err != nil {
		t.Fatalf("PeekClientHelloSNI: %v", err)
	}
	if sni != "www.youtube.com" {
		t.Fatalf("sni=%q want www.youtube.com", sni)
	}
	replayed := make([]byte, len(hello))
	if _, err := io.ReadFull(peeked, replayed); err != nil {
		t.Fatalf("replay read: %v", err)
	}
	if !bytes.Equal(replayed, hello) {
		t.Fatal("replayed ClientHello bytes differ from original")
	}

	// Plain HTTP Host peek
	h1, h2 := net.Pipe()
	defer h1.Close()
	defer h2.Close()
	req := []byte("GET / HTTP/1.1\r\nHost: www.instagram.com:80\r\n\r\n")
	go func() { _, _ = h1.Write(req) }()
	peekedHTTP, host, err := PeekClientHelloSNI(h2, time.Second)
	if err != nil || host != "www.instagram.com" {
		t.Fatalf("http peek host=%q err=%v", host, err)
	}
	gotHTTP := make([]byte, len(req))
	if _, err := io.ReadFull(peekedHTTP, gotHTTP); err != nil || !bytes.Equal(gotHTTP, req) {
		t.Fatalf("http replay mismatch: %v", err)
	}
}

// newClientStack creates a second in-memory gVisor stack acting as the host OS
// TCP client wired directly to our Netstack over IPv4 and IPv6 channels.
func newClientStack(t *testing.T, ctx context.Context, ns *Netstack) *stack.Stack {
	t.Helper()
	ep := channel.New(512, 1500, "")
	cs := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	if err := cs.CreateNIC(1, ep); err != nil {
		t.Fatalf("client CreateNIC: %v", err)
	}
	if err := cs.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom4([4]byte{10, 0, 0, 2}).WithPrefix(),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("client v4 addr: %v", err)
	}
	v6Local := netip.MustParseAddr("2001:db8::2").As16()
	if err := cs.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom16(v6Local).WithPrefix(),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("client v6 addr: %v", err)
	}
	cs.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: 1},
		{Destination: header.IPv6EmptySubnet, NIC: 1},
	})

	// Pump client outbound -> Netstack inbound
	go func() {
		for {
			pb := ep.ReadContext(ctx)
			if pb == nil {
				return
			}
			v := pb.ToView()
			raw := append([]byte(nil), v.AsSlice()...)
			v.Release()
			pb.DecRef()
			ns.InjectOutbound(raw)
		}
	}()
	// Pump Netstack inbound reply -> client stack
	go func() {
		for {
			raw, ok := ns.ReadInbound(ctx)
			if !ok {
				return
			}
			proto := ipv4.ProtocolNumber
			if len(raw) > 0 && raw[0]>>4 == 6 {
				proto = ipv6.ProtocolNumber
			}
			pb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
			ep.InjectInbound(proto, pb)
			pb.DecRef()
		}
	}()
	t.Cleanup(func() {
		cs.Close()
		ep.Close()
	})
	return cs
}

func startEchoServer(t *testing.T, prefix string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				data, _ := io.ReadAll(conn)
				_, _ = conn.Write(append([]byte(prefix), data...))
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestNetstackEndToEndIPv4IPv6SharedIPAndRST(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tunnelSrv, stopTunnel := startEchoServer(t, "TUNNEL:")
	defer stopTunnel()
	directSrv, stopDirect := startEchoServer(t, "DIRECT:")
	defer stopDirect()

	domains := NewDomainTable(nil)
	domains.SetDomains([]string{"youtube.com", "instagram.com"})

	var mu sync.Mutex
	var tunnelHosts []string
	var directCount int
	failNextTunnel := false

	ns, err := NewNetstack(ctx, StackOptions{
		Domains: domains,
		DialTunnel: func(dctx context.Context, host string, remote netip.AddrPort) (net.Conn, error) {
			mu.Lock()
			fail := failNextTunnel
			tunnelHosts = append(tunnelHosts, host)
			mu.Unlock()
			if fail {
				return nil, errors.New("tunnel unreachable")
			}
			return (&net.Dialer{}).DialContext(dctx, "tcp", tunnelSrv)
		},
		DialDirect: func(dctx context.Context, remote netip.AddrPort) (net.Conn, error) {
			mu.Lock()
			directCount++
			mu.Unlock()
			return (&net.Dialer{}).DialContext(dctx, "tcp", directSrv)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ns.Close()

	client := newClientStack(t, ctx, ns)

	// 1. IPv4 reserve domain -> DialTunnel + exact ClientHello replay + clean half-close FIN
	helloYT := buildTestClientHello("www.youtube.com")
	c1, err := gonet.DialContextTCP(ctx, client, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{142, 250, 74, 14}),
		Port: 443,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("v4 dial youtube: %v", err)
	}
	if _, err := c1.Write(helloYT); err != nil {
		t.Fatal(err)
	}
	_ = c1.CloseWrite()
	resp1, err := io.ReadAll(c1)
	_ = c1.Close()
	if err != nil {
		t.Fatalf("v4 read youtube: %v", err)
	}
	if !bytes.Equal(resp1, append([]byte("TUNNEL:"), helloYT...)) {
		t.Fatalf("v4 youtube response mismatch: got len %d", len(resp1))
	}

	// 2. Shared IPv4 carrying non-reserve domain (www.google.com) -> DialDirect!
	helloGoogle := buildTestClientHello("www.google.com")
	c2, err := gonet.DialContextTCP(ctx, client, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{142, 250, 74, 14}),
		Port: 443,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("v4 dial shared google: %v", err)
	}
	if _, err := c2.Write(helloGoogle); err != nil {
		t.Fatal(err)
	}
	_ = c2.CloseWrite()
	resp2, err := io.ReadAll(c2)
	_ = c2.Close()
	if err != nil {
		t.Fatalf("v4 read shared google: %v", err)
	}
	if !bytes.Equal(resp2, append([]byte("DIRECT:"), helloGoogle...)) {
		t.Fatalf("shared IP non-reserve SNI must go direct, got %q", resp2[:min(16, len(resp2))])
	}

	// 3. IPv6 reserve domain -> DialTunnel over IPv6!
	helloIG := buildTestClientHello("www.instagram.com")
	v6Dst := netip.MustParseAddr("2a03:2880:f12f:83:face:b00c:0:25de").As16()
	c3, err := gonet.DialContextTCP(ctx, client, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom16(v6Dst),
		Port: 443,
	}, ipv6.ProtocolNumber)
	if err != nil {
		t.Fatalf("v6 dial instagram: %v", err)
	}
	if _, err := c3.Write(helloIG); err != nil {
		t.Fatal(err)
	}
	_ = c3.CloseWrite()
	resp3, err := io.ReadAll(c3)
	_ = c3.Close()
	if err != nil {
		t.Fatalf("v6 read instagram: %v", err)
	}
	if !bytes.Equal(resp3, append([]byte("TUNNEL:"), helloIG...)) {
		t.Fatalf("v6 instagram response mismatch")
	}

	// 4. Dial failure -> immediate TCP RST (never hangs!)
	mu.Lock()
	failNextTunnel = true
	mu.Unlock()
	c4, err := gonet.DialContextTCP(ctx, client, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{142, 250, 74, 14}),
		Port: 443,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("v4 dial rst test: %v", err)
	}
	_, _ = c4.Write(helloYT)
	_ = c4.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	_, rerr := c4.Read(buf)
	_ = c4.Close()
	if rerr == nil {
		t.Fatal("expected RST/error on tunnel dial failure")
	}

	mu.Lock()
	defer mu.Unlock()
	if directCount != 1 {
		t.Fatalf("directCount=%d want 1", directCount)
	}
	if len(tunnelHosts) != 3 || tunnelHosts[0] != "www.youtube.com" || tunnelHosts[1] != "www.instagram.com" {
		t.Fatalf("unexpected tunnelHosts: %v", tunnelHosts)
	}
}

func TestSelfPortTrackerAntiLoop(t *testing.T) {
	tr := newSelfPortTracker()
	tr.Register(54321)
	if !tr.IsOwnPort(54321, false) {
		t.Fatal("registered port must be recognized as own")
	}
	tr.Unregister(54321)
	if tr.IsOwnPort(54321, false) {
		t.Fatal("unregistered port must not be recognized")
	}

	// On Windows, verify real GetExtendedTcpTable detects our own live TCP socket!
	if runtime.GOOS == "windows" {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		port := uint16(ln.Addr().(*net.TCPAddr).Port)
		if !tr.IsOwnPort(port, false) {
			t.Fatalf("Windows GetExtendedTcpTable did not detect own listening TCP port %d", port)
		}
	}
}
