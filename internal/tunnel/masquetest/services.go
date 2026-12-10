package masquetest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// Адреса, которые узел отдаёт изнутри туннеля.
var (
	// LookupName резолвится в LookupIPv4 и LookupIPv6; остальные имена — NXDOMAIN.
	LookupName = "test.evasion"
	LookupIPv4 = netip.MustParseAddr("10.9.8.7")
	LookupIPv6 = netip.MustParseAddr("2001:db8::9")
	// EchoAddr — TCP-эхо.
	EchoAddr = "1.1.1.1:7"
	// Trace — ответ https://1.1.1.1/cdn-cgi/trace.
	Trace = "fl=1\ncolo=TST\nloc=ZZ\nip=203.0.113.9\nwarp=on\n"
)

var (
	traceOnce  sync.Once
	traceRoots *x509.CertPool
	traceCert  tls.Certificate
)

func makeTraceCert() {
	ca, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &ca.PublicKey, ca)
	caCert, _ := x509.ParseCertificate(caDER)
	leaf, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafDER, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IPAddresses:  []net.IP{net.IPv4(1, 1, 1, 1)},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, caCert, &leaf.PublicKey, ca)
	traceRoots = x509.NewCertPool()
	traceRoots.AddCert(caCert)
	traceCert = tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leaf}
}

// TraceRoots — корень, которому надо доверять для https://1.1.1.1 внутри туннеля.
func TraceRoots() *x509.CertPool {
	traceOnce.Do(makeTraceCert)
	return traceRoots
}

// serveServices поднимает службы узла на его стеке.
func serveServices(stack *netstack.Net) {
	serveServicesWithTraceDelay(stack, 0)
}

func serveServicesWithTraceDelay(stack *netstack.Net, traceDelay time.Duration) {
	TraceRoots()
	for _, addr := range []string{"1.1.1.1:53", "8.8.8.8:53"} {
		go serveDNS(stack, netip.MustParseAddrPort(addr))
	}
	go serveEcho(stack)
	go serveTrace(stack, traceDelay)
}

func serveDNS(stack *netstack.Net, addr netip.AddrPort) {
	pc, err := stack.ListenUDPAddrPort(addr)
	if err != nil {
		return
	}
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if n >= 12 {
			_, _ = pc.WriteTo(dnsAnswer(buf[:n]), from)
		}
	}
}

func dnsAnswer(q []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil {
		return nil
	}
	question, err := p.Question()
	if err != nil {
		out := append([]byte(nil), q...)
		out[2] |= 0x80
		return out
	}
	rh := dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: h.RecursionDesired, RecursionAvailable: true}
	known := question.Name.String() == LookupName+"."
	if !known {
		rh.RCode = dnsmessage.RCodeNameError
	}
	b := dnsmessage.NewBuilder(nil, rh)
	_ = b.StartQuestions()
	_ = b.Question(question)
	_ = b.StartAnswers()
	if known {
		res := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60}
		switch question.Type {
		case dnsmessage.TypeA:
			_ = b.AResource(res, dnsmessage.AResource{A: LookupIPv4.As4()})
		case dnsmessage.TypeAAAA:
			_ = b.AAAAResource(res, dnsmessage.AAAAResource{AAAA: LookupIPv6.As16()})
		}
	}
	out, _ := b.Finish()
	return out
}

func serveEcho(stack *netstack.Net) {
	ln, err := stack.ListenTCPAddrPort(netip.MustParseAddrPort(EchoAddr))
	if err != nil {
		return
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}()
	}
}

func serveTrace(stack *netstack.Net, delay time.Duration) {
	ln, err := stack.ListenTCPAddrPort(netip.MustParseAddrPort("1.1.1.1:443"))
	if err != nil {
		return
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-r.Context().Done():
			return
		case <-timer.C:
		}
		_, _ = io.WriteString(w, Trace)
	})}
	_ = srv.Serve(tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{traceCert}}))
}
