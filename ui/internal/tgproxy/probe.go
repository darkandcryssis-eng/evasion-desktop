package tgproxy

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// CheckRoutes uses an unauthenticated MTProto nonce exchange; it never logs in.
func (s *Server) CheckRoutes(ctx context.Context) []RouteStatus { return s.router.checkRoutes(ctx) }

func CheckRoutes(ctx context.Context, community bool) []RouteStatus {
	r := newRouter(nil, community)
	defer r.pool.close()
	return r.checkRoutes(ctx)
}

// healthCheckDCs lists the official Telegram data centers probed during
// per-DC health checks (messages, media, and IPv6 DC routes).
var healthCheckDCs = []int{1, 2, 3, 4, 5}

// DCHealth summarizes verified MTProto/WSS reachability for a single Telegram
// data center, keeping messages, media, and IPv6 DC status separate.
type DCHealth struct {
	DC                int   `json:"dc"`
	MessagesOK        bool  `json:"messagesOk"`
	MediaOK           bool  `json:"mediaOk"`
	IPv6OK            bool  `json:"ipv6Ok"`
	MessagesLatencyMS int64 `json:"messagesLatencyMs,omitempty"`
	MediaLatencyMS    int64 `json:"mediaLatencyMs,omitempty"`
}

// SummarizeDCHealth aggregates per-DC verified route statuses recorded at or
// after since (or all verified statuses if since is zero).
func SummarizeDCHealth(routes []RouteStatus, since time.Time) []DCHealth {
	byDC := make(map[int]*DCHealth, len(healthCheckDCs))
	for _, dc := range healthCheckDCs {
		byDC[dc] = &DCHealth{DC: dc}
	}
	for _, r := range routes {
		if r.Status != "verified" {
			continue
		}
		if !since.IsZero() {
			checked, err := time.Parse(time.RFC3339Nano, r.CheckedAt)
			if err != nil || checked.Before(since) {
				continue
			}
		}
		h, ok := byDC[r.DC]
		if !ok {
			continue
		}
		if r.IPv6 {
			h.IPv6OK = true
		}
		if r.Media {
			if !h.MediaOK || (r.LatencyMS > 0 && (h.MediaLatencyMS == 0 || r.LatencyMS < h.MediaLatencyMS)) {
				h.MediaLatencyMS = r.LatencyMS
			}
			h.MediaOK = true
		} else {
			if !h.MessagesOK || (r.LatencyMS > 0 && (h.MessagesLatencyMS == 0 || r.LatencyMS < h.MessagesLatencyMS)) {
				h.MessagesLatencyMS = r.LatencyMS
			}
			h.MessagesOK = true
		}
	}
	out := make([]DCHealth, 0, len(healthCheckDCs))
	for _, dc := range healthCheckDCs {
		out = append(out, *byDC[dc])
	}
	return out
}

func healthCheckCandidatesForDC(dc int, media bool) []route {
	official := routesFor(dc, media)
	// Keep per-DC probe set focused: primary WSS, fronting WSS, IPv4 TCP, and IPv6 DC routes.
	var out []route
	if len(official) > 0 {
		out = append(out, official[0])
	}
	for _, c := range official {
		if c.fronting {
			out = append(out, c)
			break
		}
	}
	if w6, ok := wss6Route(dc, media); ok {
		out = append(out, w6)
	}
	out = append(out, tcpRoute(dc, media))
	if t6, ok := tcp6Route(dc, media); ok {
		out = append(out, t6)
	}
	return out
}

func (r *router) checkRoutes(ctx context.Context) []RouteStatus {
	var candidates []route
	if r.tunnel != nil {
		candidates = append(candidates, tunnelRoute(2, false), tunnelRoute(2, true))
	}
	// Probe DC2 messages/media first (default DC), then DC1, DC3, DC4, DC5.
	order := []int{2, 1, 3, 4, 5}
	for _, dc := range order {
		candidates = append(candidates, healthCheckCandidatesForDC(dc, false)...)
		candidates = append(candidates, healthCheckCandidatesForDC(dc, true)...)
	}
	if r.community {
		domains := r.domains.forDC(2)
		for _, domain := range domains[:min(4, len(domains))] {
			candidates = append(candidates, communityRoutes(2, false, domain)...)
		}
	}
	var wg sync.WaitGroup
	jobs := make(chan route)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for candidate := range jobs {
				r.probeRoute(ctx, candidate, 4*time.Second)
			}
		}()
	}
send:
	for _, candidate := range candidates {
		select {
		case jobs <- candidate:
		case <-ctx.Done():
			break send
		}
	}
	close(jobs)
	wg.Wait()
	return r.snapshot()
}

func (r *router) probeRoute(ctx context.Context, candidate route, timeout time.Duration) {
	r.probeRouteWithDial(ctx, candidate, timeout, r.dialBackground)
}

func (r *router) probeFailoverRoute(ctx context.Context, candidate route, timeout time.Duration) {
	r.probeRouteWithDial(ctx, candidate, timeout, func(ctx context.Context, c route) (peer, error) {
		p, _, err := r.dialRouteWithSlots(ctx, r.failover, c, 0)
		return p, err
	})
}

func (r *router) probeRouteWithDial(ctx context.Context, candidate route, timeout time.Duration, dial func(context.Context, route) (peer, error)) {
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	started := time.Now()
	p, err := dial(probeCtx, candidate)
	if err == nil {
		err = probePeer(probeCtx, p, candidate)
		if err != nil {
			if probeCtx.Err() != nil {
				err = probeCtx.Err()
			}
			err = protocolProbeError{err}
		}
	}
	if p != nil {
		_ = p.Close()
	}
	if err == nil {
		r.success(candidate.id, time.Since(started))
	} else if ctx.Err() == nil {
		r.failure(candidate.id, err)
	}
}

type protocolProbeError struct{ error }

func (e protocolProbeError) Unwrap() error { return e.error }

func routeFailure(err error) (string, string) {
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var timeout net.Error
	var protocol protocolProbeError
	switch {
	case errors.As(err, &dns):
		return "dns_error", "DNS не определил адрес узла"
	case errors.As(err, &cert):
		return "tls_certificate", "Сертификат узла не прошёл проверку"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		if errors.As(err, &protocol) {
			return "mtproto_timeout", "Канал открыт, но Telegram не ответил вовремя"
		}
		return "channel_timeout", "Узел не открыл канал вовремя"
	default:
		if errors.As(err, &protocol) {
			return "mtproto_error", "Канал открыт, но ответ Telegram не подтверждён"
		}
		return "channel_error", "Не удалось открыть канал к узлу"
	}
}

func probePeer(ctx context.Context, p peer, candidate route) error {
	stop := context.AfterFunc(ctx, func() { _ = p.Close() })
	defer stop()
	init, enc, dec, err := relayHandshake(handshake{dc: candidate.dc, media: candidate.media, protocol: 0xef})
	if err != nil {
		return err
	}
	if err := p.WritePacket(bytes.NewReader(init), int64(len(init))); err != nil {
		return err
	}
	request := make([]byte, 40)
	now := time.Now()
	binary.LittleEndian.PutUint64(request[8:16], uint64(now.Unix())<<32|uint64(now.Nanosecond())&^3)
	binary.LittleEndian.PutUint32(request[16:20], 20)
	binary.LittleEndian.PutUint32(request[20:24], 0xbe7e8ef1)
	if _, err := rand.Read(request[24:40]); err != nil {
		return err
	}
	frame := append([]byte{10}, request...)
	enc.XORKeyStream(frame, frame)
	if err := p.WritePacket(bytes.NewReader(frame), int64(len(frame))); err != nil {
		return err
	}
	reader := &cipher.StreamReader{S: dec, R: p}
	_, size, err := readPacketHeader(reader, 0xef)
	if err != nil {
		return err
	}
	if size < 40 || size > 1024 {
		return errors.New("unexpected MTProto reply size")
	}
	response := make([]byte, size)
	if _, err := io.ReadFull(reader, response); err != nil {
		return err
	}
	if !bytes.Equal(response[:8], make([]byte, 8)) || binary.LittleEndian.Uint32(response[20:24]) != 0x05162463 || !bytes.Equal(response[24:40], request[24:40]) {
		return errors.New("unexpected MTProto nonce response")
	}
	return nil
}
