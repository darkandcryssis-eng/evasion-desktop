package main

import (
	"context"
	"log/slog"
	"net/netip"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/packet"
	"github.com/fitting-1c/evasion/internal/proxy"
	"github.com/fitting-1c/evasion/internal/windivert"
)

const (
	youtubeMediaFilter = "inbound and tcp and tcp.SrcPort == 443 and not impostor and " +
		"(tcp.PayloadLength > 0 or tcp.Fin or tcp.Rst)"
	youtubeMediaMinBytes   = 12 << 10
	youtubeMediaMaxBytes   = 32 << 10
	youtubeMediaIdle       = 6 * time.Second
	youtubeMediaWindow     = 30 * time.Second
	youtubeMediaMinStalls  = 2
	youtubeMediaFlowLimit  = 512
	youtubeMediaRangeLimit = 32
)

type youtubeMediaKey struct {
	remote netip.AddrPort
	local  uint16
}

type youtubeMediaRange struct{ start, end int }

type youtubeMediaFlow struct {
	host       string
	registered time.Time
	progress   time.Time
	baseSeq    uint32
	ranges     []youtubeMediaRange
	bytes      int
}

func (f *youtubeMediaFlow) add(seq uint32, size int, now time.Time) {
	if len(f.ranges) == 0 {
		f.baseSeq = seq
	}
	// Unwrap around the first observed sequence. Only the start of the stream is tracked.
	start := int(int32(seq - f.baseSeq))
	end := start + size
	i := 0
	for i < len(f.ranges) && f.ranges[i].end < start {
		i++
	}
	j, overlap := i, 0
	for j < len(f.ranges) && f.ranges[j].start <= end {
		r := f.ranges[j]
		start, end = min(start, r.start), max(end, r.end)
		overlap += r.end - r.start
		j++
	}
	if added := end - start - overlap; added > 0 {
		f.bytes += added
		f.progress = now
		if i == j {
			f.ranges = append(f.ranges, youtubeMediaRange{})
			copy(f.ranges[i+1:], f.ranges[i:])
		} else {
			f.ranges = append(f.ranges[:i+1], f.ranges[j:]...)
		}
		f.ranges[i] = youtubeMediaRange{start, end}
	}
}

type youtubeMediaStall struct {
	at   time.Time
	host string
}

// All state is protected by youtubeMux.mu.
type youtubeMediaStalls struct {
	enabled bool
	flows   map[youtubeMediaKey]*youtubeMediaFlow
	recent  []youtubeMediaStall
}

func (s *youtubeMediaStalls) reset() {
	clear(s.flows)
	s.recent = nil
}

func (s *youtubeMediaStalls) register(m proxy.ConnMeta, now time.Time) {
	if !s.enabled || m.LocalPort == 0 || m.Port != 443 || now.Unix() < youtubeFlakyQuiet.Load() ||
		len(s.flows) >= youtubeMediaFlowLimit {
		return
	}
	ip, err := netip.ParseAddr(m.Host)
	if err != nil {
		return
	}
	key := youtubeMediaKey{netip.AddrPortFrom(ip.Unmap(), m.Port), m.LocalPort}
	if s.flows[key] == nil {
		if s.flows == nil {
			s.flows = make(map[youtubeMediaKey]*youtubeMediaFlow)
		}
		s.flows[key] = &youtubeMediaFlow{host: m.SNI, registered: now, progress: now}
	}
}

func (s *youtubeMediaStalls) inbound(key youtubeMediaKey, seq uint32, size int, flags uint8, now time.Time) bool {
	f := s.flows[key]
	if f == nil {
		return false
	}
	if f.registered.Unix() < youtubeFlakyQuiet.Load() {
		delete(s.flows, key)
		return false
	}
	if size > 0 {
		f.add(seq, size, now)
	}
	switch {
	case f.bytes >= youtubeMediaMaxBytes || len(f.ranges) > youtubeMediaRangeLimit:
		delete(s.flows, key)
	case flags&packet.FlagRST != 0:
		delete(s.flows, key)
		return f.bytes >= youtubeMediaMinBytes && s.record(f.host, now)
	case flags&packet.FlagFIN != 0:
		delete(s.flows, key)
	}
	return false
}

func (s *youtubeMediaStalls) sweep(now time.Time) bool {
	wake := false
	quiet := youtubeFlakyQuiet.Load()
	for key, f := range s.flows {
		switch {
		case f.registered.Unix() < quiet:
			delete(s.flows, key)
		case f.bytes >= youtubeMediaMinBytes && now.Sub(f.progress) >= youtubeMediaIdle:
			delete(s.flows, key)
			wake = s.record(f.host, now) || wake
		case now.Sub(f.progress) >= youtubeMediaWindow:
			delete(s.flows, key)
		}
	}
	return wake
}

func (s *youtubeMediaStalls) prune(now time.Time) {
	quiet := youtubeFlakyQuiet.Load()
	for len(s.recent) > 0 && (now.Sub(s.recent[0].at) >= youtubeMediaWindow || s.recent[0].at.Unix() < quiet) {
		s.recent = s.recent[1:]
	}
}

func (s *youtubeMediaStalls) record(host string, now time.Time) bool {
	s.prune(now)
	if now.Unix() < youtubeFlakyQuiet.Load() {
		return false
	}
	if len(s.recent) < youtubeMediaMinStalls {
		s.recent = append(s.recent, youtubeMediaStall{now, host})
		return len(s.recent) == youtubeMediaMinStalls
	}
	// Keep the newest pair while a recovery round is in progress.
	s.recent[0], s.recent[1] = s.recent[1], youtubeMediaStall{now, host}
	return false
}

func (p *youtubeMux) takeMediaStalls(now time.Time) (string, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mediaStalls.prune(now)
	stalls := p.mediaStalls.recent
	if len(stalls) < youtubeMediaMinStalls {
		return "", 0
	}
	p.mediaStalls.recent = nil
	return stalls[len(stalls)-1].host, len(stalls)
}

func (p *youtubeMux) wakeForMediaStall() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func (p *youtubeMux) observeMediaPacket(pkt capture.Packet) {
	if pkt.Dir != core.DirectionInbound {
		return
	}
	d, err := packet.Dissect(pkt.Data)
	if err != nil || d.Protocol != packet.ProtoTCP {
		return
	}
	h, ok := d.TCP(pkt.Data)
	if !ok || h.SrcPort() != 443 {
		return
	}
	var src []byte
	if ip, ok := d.IPv4(pkt.Data); ok {
		src = ip.Src()
	} else if ip, ok := d.IPv6(pkt.Data); ok {
		src = ip.Src()
	}
	addr, ok := netip.AddrFromSlice(src)
	if !ok {
		return
	}
	key := youtubeMediaKey{netip.AddrPortFrom(addr.Unmap(), h.SrcPort()), h.DstPort()}
	p.mu.Lock()
	wake := p.mediaStalls.inbound(key, h.Seq(), d.PayloadLen, h.Flags(), time.Now())
	p.mu.Unlock()
	if wake {
		p.wakeForMediaStall()
	}
}

func startYouTubeMediaObserver(ctx context.Context, p *youtubeMux, log *slog.Logger) func() {
	handle, err := windivert.Observe(youtubeMediaFilter)
	if err != nil {
		log.Warn("YouTube: наблюдение за потоками видео недоступно", "ошибка", err)
		return func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	closed := make(chan struct{})
	context.AfterFunc(ctx, func() {
		_ = handle.Close()
		close(closed)
	})
	p.mu.Lock()
	p.mediaStalls.enabled = true
	p.mu.Unlock()
	received, swept := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(received)
		defer cancel()
		defer func() {
			p.mu.Lock()
			p.mediaStalls.enabled = false
			p.mediaStalls.reset()
			p.mu.Unlock()
		}()
		for ctx.Err() == nil {
			pkt, err := handle.Recv()
			if err != nil {
				if ctx.Err() == nil {
					log.Warn("YouTube: наблюдение за потоками видео остановлено", "ошибка", err)
				}
				return
			}
			p.observeMediaPacket(pkt)
		}
	}()
	go func() {
		defer close(swept)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				p.mu.Lock()
				wake := p.mediaStalls.sweep(time.Now())
				p.mu.Unlock()
				if wake {
					p.wakeForMediaStall()
				}
			}
		}
	}()
	return func() {
		cancel()
		<-closed
		<-received
		<-swept
	}
}
