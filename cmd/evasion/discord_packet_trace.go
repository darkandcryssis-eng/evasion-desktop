package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/packet"
	"github.com/fitting-1c/evasion/internal/windivert"
)

const (
	discordPacketTraceMessage        = "Discord TCP: диагностический снимок"
	discordPacketTraceLimit          = 20
	discordPacketTraceWindow         = 8 * time.Second
	discordPacketTracePriority int16 = 110
	discordPacketTraceFilter         = "tcp and (" +
		"(outbound and tcp.DstPort == 443 and tcp.Payload[0] == 22 and tcp.Payload[1] == 3) or " +
		"(inbound and tcp.SrcPort == 443 and ((tcp.Syn and tcp.Ack) or tcp.Rst or " +
		"((tcp.Payload[0] == 21 or tcp.Payload[0] == 22) and tcp.Payload[1] == 3))))"
)

type discordPacketKey struct{ local, remote netip.AddrPort }

type discordPacketInterface struct {
	seen     bool
	ifIdx    uint32
	subIdx   uint32
	impostor bool
}

func (i discordPacketInterface) String() string {
	if !i.seen {
		return "-"
	}
	return fmt.Sprintf("%d/%d", i.ifIdx, i.subIdx)
}

type discordPacketSample struct {
	host, source, outcome, replyKind string
	strategy                         core.StrategyID
	hello, synAck, reply, rst        discordPacketInterface
	rstTTL                           uint8
}

type discordRecentSynAck struct {
	key discordPacketKey
	at  time.Time
	via discordPacketInterface
}

type discordPacketTrace struct {
	logger   *slog.Logger
	excluded uint32
	tun      bool
	mu       sync.Mutex
	closed   bool
	count    int
	flows    map[discordPacketKey]*discordPacketSample
	sources  []netip.Addr
	recent   [128]discordRecentSynAck
	next     int
}

type discordTraceCapture interface {
	capture.PacketSource
	Close() error
}

func newDiscordPacketTrace(logger *slog.Logger, tun bool, excluded uint32) *discordPacketTrace {
	if os.Getenv("EVASION_DISCORD_PACKET_TRACE") != "1" {
		return nil
	}
	return &discordPacketTrace{logger: logger, tun: tun, excluded: excluded}
}

func openDiscordPacketTrace() (discordTraceCapture, error) {
	return windivert.ObservePriority(discordPacketTraceFilter, discordPacketTracePriority)
}

func (t *discordPacketTrace) start(ctx context.Context, open func() (discordTraceCapture, error)) func() {
	if t == nil || ctx.Err() != nil {
		return nil
	}
	handle, err := open()
	if err != nil {
		t.logger.Warn("Discord TCP: наблюдение пакетов недоступно", "err", err)
		return nil
	}
	t.mu.Lock()
	t.flows = make(map[discordPacketKey]*discordPacketSample)
	t.mu.Unlock()
	traceCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	var once sync.Once
	closeHandle := func() { once.Do(func() { _ = handle.Close() }) }
	stopClose := context.AfterFunc(traceCtx, closeHandle)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer t.close()
		defer cancel()
		defer closeHandle()
		for traceCtx.Err() == nil {
			pkt, err := handle.Recv()
			if err != nil {
				if traceCtx.Err() == nil {
					t.logger.Warn("Discord TCP: наблюдение пакетов остановлено", "err", err)
				}
				return
			}
			t.observe(pkt, time.Now())
		}
	}()
	return func() {
		cancel()
		stopClose()
		closeHandle()
		<-done
	}
}

func discordPacketHost(host string) bool {
	return host == discordGatewayHost || host == "discord.com" || host == "updates.discord.com"
}

func traceDiscordDial[D ~func(context.Context, string, string) (net.Conn, error)](trace *discordPacketTrace, dial D) D {
	if trace == nil {
		return dial
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err == nil {
			host, _, _ := net.SplitHostPort(address)
			if discordPacketHost(host) {
				local, localOK := conn.LocalAddr().(*net.TCPAddr)
				remote, remoteOK := conn.RemoteAddr().(*net.TCPAddr)
				if localOK && remoteOK && remote.Port == 443 {
					l, r := local.AddrPort(), remote.AddrPort()
					trace.track(discordPacketKey{netip.AddrPortFrom(l.Addr().Unmap(), l.Port()), netip.AddrPortFrom(r.Addr().Unmap(), r.Port())}, host, time.Now())
				}
			}
		}
		return conn, err
	}
}

func (t *discordPacketTrace) track(key discordPacketKey, host string, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || t.flows == nil || t.count >= discordPacketTraceLimit || t.flows[key] != nil {
		return
	}
	t.count++
	source := key.local.Addr()
	index := slices.Index(t.sources, source)
	if index < 0 {
		index = len(t.sources)
		t.sources = append(t.sources, source)
	}
	family := "v6"
	if source.Is4() {
		family = "v4"
	}
	s := &discordPacketSample{host: host, source: family + "#" + strconv.Itoa(index+1)}
	for i := range t.recent {
		entry := t.recent[(t.next-1-i+len(t.recent))%len(t.recent)]
		if entry.key == key && now.Sub(entry.at) <= discordPacketTraceWindow {
			s.synAck = entry.via
			break
		}
	}
	t.flows[key] = s
	time.AfterFunc(discordPacketTraceWindow, func() {
		t.mu.Lock()
		ownsSample := t.flows[key] == s
		if ownsSample {
			delete(t.flows, key)
		}
		t.mu.Unlock()
		if ownsSample {
			t.emit(key, s)
		}
	})
}

func (t *discordPacketTrace) close() {
	t.mu.Lock()
	t.closed = true
	flows := t.flows
	t.flows = nil
	t.mu.Unlock()
	for key, sample := range flows {
		t.emit(key, sample)
	}
}

func (t *discordPacketTrace) emit(key discordPacketKey, s *discordPacketSample) {
	mode := "direct"
	if t.tun {
		mode = "direct_with_tun"
	}
	outcome := s.outcome
	if outcome == "" {
		switch {
		case !s.hello.seen:
			outcome = "client_hello_not_observed"
		case t.excluded != 0 && t.excluded == s.hello.ifIdx:
			outcome = "excluded_interface"
		case s.hello.impostor:
			outcome = "impostor"
		default:
			outcome = "no_engine_decision"
		}
	}
	strategy := string(s.strategy)
	if _, err := hex.DecodeString(strategy); len(strategy) != 32 || err != nil {
		strategy = "-"
	}
	t.logger.Info(discordPacketTraceMessage, "host", s.host, "mode", mode, "src", s.source, "port", key.local.Port(),
		"hello_if", s.hello.String(), "engine", outcome, "strategy", strategy,
		"synack_if", s.synAck.String(), "reply", s.replyKind, "reply_if", s.reply.String(), "rst_if", s.rst.String(), "rst_ttl", s.rstTTL)
}

func (t *discordPacketTrace) decision(pkt capture.Packet, host string, id core.StrategyID, outcome string) {
	if t == nil || !discordPacketHost(host) {
		return
	}
	p, ok := decodeDiscordTracePacket(pkt)
	if !ok {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if s := t.flows[p.key]; s != nil && s.outcome == "" {
		if !s.hello.seen {
			s.hello = p.via
		}
		s.outcome = outcome
		s.strategy = id
	}
}

func (t *discordPacketTrace) observe(pkt capture.Packet, now time.Time) {
	p, ok := decodeDiscordTracePacket(pkt)
	if !ok {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.flows[p.key]
	if pkt.Dir == core.DirectionOutbound {
		if s != nil && !s.hello.seen && len(p.payload) >= 2 && p.payload[0] == 22 && p.payload[1] == 3 {
			s.hello = p.via
		}
		return
	}
	switch {
	case p.flags&(packet.FlagSYN|packet.FlagACK) == packet.FlagSYN|packet.FlagACK:
		if s != nil {
			s.synAck = p.via
		} else if t.count < discordPacketTraceLimit {
			t.recent[t.next] = discordRecentSynAck{key: p.key, at: now, via: p.via}
			t.next = (t.next + 1) % len(t.recent)
		}
	case s == nil:
	case p.flags&packet.FlagRST != 0 && !s.rst.seen:
		s.rst, s.rstTTL = p.via, p.ttl
	case !s.reply.seen && len(p.payload) >= 2 && (p.payload[0] == 21 || p.payload[0] == 22) && p.payload[1] == 3:
		s.reply, s.replyKind = p.via, "tls_bytes"
		if len(p.payload) >= 6 && p.payload[0] == 22 && p.payload[5] == 2 {
			s.replyKind = "server_hello"
		}
	}
}

type discordTracePacket struct {
	key        discordPacketKey
	via        discordPacketInterface
	flags, ttl uint8
	payload    []byte
}

func decodeDiscordTracePacket(pkt capture.Packet) (p discordTracePacket, ok bool) {
	addr, ok := pkt.Reinject.(windivert.Address)
	if !ok {
		return p, false
	}
	d, err := packet.Dissect(pkt.Data)
	if err != nil {
		return p, false
	}
	tcp, ok := d.TCP(pkt.Data)
	if !ok {
		return p, false
	}
	var src, dst []byte
	if ip, ok := d.IPv4(pkt.Data); ok {
		src, dst, p.ttl = ip.Src(), ip.Dst(), ip.TTL()
	} else if ip, ok := d.IPv6(pkt.Data); ok {
		src, dst, p.ttl = ip.Src(), ip.Dst(), ip.HopLimit()
	} else {
		return p, false
	}
	a, _ := netip.AddrFromSlice(src)
	b, _ := netip.AddrFromSlice(dst)
	from, to := netip.AddrPortFrom(a.Unmap(), tcp.SrcPort()), netip.AddrPortFrom(b.Unmap(), tcp.DstPort())
	p.key = discordPacketKey{from, to}
	if pkt.Dir == core.DirectionInbound {
		p.key = discordPacketKey{to, from}
	}
	p.via = discordPacketInterface{true, addr.IfIdx(), addr.SubIfIdx(), addr.Impostor()}
	p.flags = tcp.Flags()
	p.payload, _ = d.Payload(pkt.Data)
	return p, true
}
