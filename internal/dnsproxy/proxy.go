// Package dnsproxy provides a lightweight loopback UDP+TCP DNS proxy backed by
// dnsshield (DoH/DoT + reserve fallback). Primarily used on macOS where
// WinDivert UDP/53 interception is unavailable, and testable on any platform.
package dnsproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/dnsshield"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	DefaultListen   = "127.0.0.1:5353"
	maxUDPPacket    = 4096
	maxTCPPacket    = 65535
	queryTimeout    = 5 * time.Second
	maxInflight     = 64
)

// Options configures the local DNS proxy.
type Options struct {
	Listen   string
	Exchange func(ctx context.Context, query []byte) ([]byte, error)
	Logger   *slog.Logger
}

// Server serves loopback UDP and TCP DNS queries via an encrypted Exchange
// function (dnsshield.Default.Exchange by default).
type Server struct {
	ctx      context.Context
	cancel   context.CancelFunc
	exchange func(context.Context, []byte) ([]byte, error)
	log      *slog.Logger

	udpConn net.PacketConn
	tcpLn   net.Listener
	addr    string

	sem       chan struct{}
	wg        sync.WaitGroup
	closeOnce sync.Once
}

// Start opens loopback UDP and TCP listeners on opts.Listen (default 127.0.0.1:5353).
func Start(parent context.Context, opts Options) (*Server, error) {
	listen := opts.Listen
	if listen == "" {
		listen = DefaultListen
	}
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		return nil, errors.New("dnsproxy: loopback listen address required")
	}

	exchange := opts.Exchange
	if exchange == nil {
		exchange = dnsshield.Default.Exchange
	}

	udpConn, err := net.ListenPacket("udp", listen)
	if err != nil {
		return nil, err
	}
	// Bind TCP on the exact same port as UDP (works cleanly when port is :0 too).
	actualAddr := udpConn.LocalAddr().String()
	tcpLn, err := net.Listen("tcp", actualAddr)
	if err != nil {
		_ = udpConn.Close()
		return nil, err
	}

	ctx, cancel := context.WithCancel(parent)
	s := &Server{
		ctx:      ctx,
		cancel:   cancel,
		exchange: exchange,
		log:      opts.Logger,
		udpConn:  udpConn,
		tcpLn:    tcpLn,
		addr:     actualAddr,
		sem:      make(chan struct{}, maxInflight),
	}

	s.wg.Add(2)
	go s.serveUDP()
	go s.serveTCP()
	return s, nil
}

// Addr returns the bound loopback host:port string.
func (s *Server) Addr() string { return s.addr }

// Close shuts down both UDP and TCP listeners and waits for active queries.
func (s *Server) Close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		s.cancel()
		_ = s.udpConn.Close()
		_ = s.tcpLn.Close()
		s.wg.Wait()
	})
}

func (s *Server) serveUDP() {
	defer s.wg.Done()
	buf := make([]byte, maxUDPPacket)
	for {
		n, peer, err := s.udpConn.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < 12 {
			continue
		}
		query := append([]byte(nil), buf[:n]...)
		select {
		case s.sem <- struct{}{}:
		case <-s.ctx.Done():
			return
		}
		s.wg.Add(1)
		go func(q []byte, dst net.Addr) {
			defer s.wg.Done()
			defer func() { <-s.sem }()
			resp := s.handleQuery(q)
			if len(resp) > 0 {
				_, _ = s.udpConn.WriteTo(resp, dst)
			}
		}(query, peer)
	}
}

func (s *Server) serveTCP() {
	defer s.wg.Done()
	for {
		conn, err := s.tcpLn.Accept()
		if err != nil {
			return
		}
		select {
		case s.sem <- struct{}{}:
		case <-s.ctx.Done():
			_ = conn.Close()
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() { <-s.sem }()
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(queryTimeout))
			var lenBuf [2]byte
			if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
				return
			}
			size := int(binary.BigEndian.Uint16(lenBuf[:]))
			if size < 12 || size > maxTCPPacket {
				return
			}
			q := make([]byte, size)
			if _, err := io.ReadFull(c, q); err != nil {
				return
			}
			resp := s.handleQuery(q)
			if len(resp) == 0 || len(resp) > maxTCPPacket {
				return
			}
			var outLen [2]byte
			binary.BigEndian.PutUint16(outLen[:], uint16(len(resp)))
			_, _ = c.Write(outLen[:])
			_, _ = c.Write(resp)
		}(conn)
	}
}

func (s *Server) handleQuery(query []byte) []byte {
	qctx, cancel := context.WithTimeout(s.ctx, queryTimeout)
	defer cancel()
	resp, err := s.exchange(qctx, query)
	if err == nil && len(resp) >= 12 {
		return resp
	}
	return buildServFail(query)
}

func buildServFail(query []byte) []byte {
	var msg dnsmessage.Message
	if err := msg.Unpack(query); err != nil {
		return nil
	}
	reply := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               msg.ID,
			Response:         true,
			OpCode:           msg.OpCode,
			RecursionDesired: msg.RecursionDesired,
			RCode:            dnsmessage.RCodeServerFailure,
		},
		Questions: msg.Questions,
	}
	out, err := reply.Pack()
	if err != nil {
		return nil
	}
	return out
}
