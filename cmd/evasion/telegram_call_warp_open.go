package main

import (
	"context"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/fitting-1c/evasion/internal/tunnel"
)

// openTelegramWARPTunnel поднимает отдельный туннель WARP для звонка Telegram:
// перебирает несколько адресов Cloudflare, а не только порты сохранённого, и
// проверяет, что через туннель проходит UDP.
func openTelegramWARPTunnel(ctx context.Context, dir string, portWait time.Duration, parallelBatch int, obfs tunnel.Obfuscation, retryDiscovery bool, exclude map[string]struct{}, logger *slog.Logger) (*tunnel.Tunnel, error) {
	stateFile := telegramCallWARPStateFile
	path := filepath.Join(dir, stateFile)
	acc, err := warpAccountFor(ctx, path, stateFile, logger)
	if err != nil {
		return nil, err
	}
	started := time.Now()
	opts := tunnel.Options{Account: acc, Logger: slog.New(slog.DiscardHandler), Obfuscation: obfs,
		Service: tunnel.ServiceUDP, Supervisor: tunnel.Supervisor{Logger: logger}, PublicWARP: true}
	endpoints := telegramWARPDiscoveryEndpoints(acc.PeerEndpoint, exclude, retryDiscovery)
	logger.Info(warpOwner(stateFile)+": перебор адресов WARP", "адресов", len(endpoints), "параллельно", max(1, parallelBatch), "маскировка", obfuscationLabel(obfs), "мусор", obfs.Junk, "исключено", len(exclude))
	tn, err := selectTelegramWARP(ctx, endpoints, parallelBatch, func(ctx context.Context, candidates []string, batch int) (*tunnel.Tunnel, error) {
		if len(candidates) == 1 {
			logger.Info(warpOwner(stateFile)+": отдельное подключение WARP для звонка", "пир", candidates[0])
		}
		return tunnel.OpenWithFallbackEndpoints(ctx, opts, candidates, portWait, batch)
	})
	if err != nil {
		return nil, fmt.Errorf("провайдер не пропускает WARP ни на одном порту: %w", err)
	}
	// Рабочий адрес запоминается: следующий подъём начнётся с него.
	if endpoint := tn.Endpoint(); endpoint != "" && endpoint != acc.PeerEndpoint {
		acc.PeerEndpoint = endpoint
		if err := saveWARPAccount(path, acc); err != nil {
			logger.Warn(warpOwner(stateFile)+": WARP рабочий адрес не сохранён", "err", err)
		}
	}
	logger.Info(warpOwner(stateFile)+": WARP туннель готов", "пир", tn.Endpoint(), "маскировка", obfuscationLabel(obfs), "подъём_мс", time.Since(started).Milliseconds())
	return tn, nil
}

type warpCandidateSession interface {
	Endpoint() string
	Close() error
}

const warpDiscoverySettle = 40 * time.Millisecond

func selectTelegramWARP[T warpCandidateSession](ctx context.Context, endpoints []string, batch int, open func(context.Context, []string, int) (T, error)) (T, error) {
	if len(endpoints) < 2 || batch <= 1 {
		return open(ctx, endpoints, 1)
	}
	preferred, err := open(ctx, endpoints[:1], 1)
	if err == nil {
		return preferred, nil
	}
	var none T
	if ctx.Err() != nil {
		return none, ctx.Err()
	}
	// Keep the preferred peer as a last fallback in case the first failure
	// was brief. Discovery sessions all share one WireGuard identity.
	remaining := make([]string, 0, len(endpoints))
	remaining = append(remaining, endpoints[1:]...)
	remaining = append(remaining, endpoints[0])
	discovery, err := open(ctx, remaining, batch)
	if err != nil {
		return none, err
	}
	endpoint := discovery.Endpoint()
	if err := discovery.Close(); err != nil {
		return none, fmt.Errorf("закрытие пробной сессии WARP: %w", err)
	}
	// A same-key handshake immediately after discovery can be rate limited.
	settle := time.NewTimer(warpDiscoverySettle)
	defer settle.Stop()
	select {
	case <-ctx.Done():
		return none, ctx.Err()
	case <-settle.C:
	}
	// Negotiate fresh keys once no discovery session shares the identity.
	return open(ctx, []string{endpoint}, 1)
}

var warpScanOffset = byte(2 + rand.IntN(253))

func warpMultiHostEndpoints(savedEndpoint string, deprioritize map[string]struct{}) []string {
	hosts, _, ports := tunnel.WARPPools()
	return warpScanEndpoints(savedEndpoint, hosts, ports, deprioritize)
}

func warpScanEndpoints(savedEndpoint string, hosts []string, ports []int, deprioritize map[string]struct{}) []string {
	seen := make(map[string]struct{})
	var all []string
	add := func(ep string) {
		if ep == "" {
			return
		}
		if _, ok := seen[ep]; ok {
			return
		}
		seen[ep] = struct{}{}
		all = append(all, ep)
	}
	if host, _, err := net.SplitHostPort(savedEndpoint); err == nil {
		if _, err := netip.ParseAddr(host); err == nil {
			add(savedEndpoint)
		}
	}
	for i, port := range ports {
		for _, host := range hosts {
			add(net.JoinHostPort(host, strconv.Itoa(port)))
		}
		if i == min(3, len(ports)-1) {
			for j, samplePort := range ports[:min(2, len(ports))] {
				for _, ip := range warpScannedIPs(byte(2 + (int(warpScanOffset)-2+j*127)%253)) {
					add(netip.AddrPortFrom(ip, uint16(samplePort)).String())
				}
			}
		}
	}
	if len(deprioritize) == 0 {
		return all
	}
	preferred := make([]string, 0, len(all))
	deferred := make([]string, 0, len(deprioritize))
	for _, ep := range all {
		if _, slow := deprioritize[ep]; slow {
			deferred = append(deferred, ep)
		} else {
			preferred = append(preferred, ep)
		}
	}
	return append(preferred, deferred...)
}

func warpScannedIPs(offset byte) []netip.Addr {
	var ips []netip.Addr
	for _, block := range []byte{192, 193, 194, 195} {
		ip := [4]byte{162, 159, block, offset}
		ips = append(ips, netip.AddrFrom4(ip))
		ip6 := netip.MustParseAddr("2606:4700:d0::").As16()
		ip6[5] += block % 2
		copy(ip6[12:], ip[:])
		ips = append(ips, netip.AddrFrom16(ip6))
	}
	for _, block := range []byte{96, 97, 98, 99} {
		ips = append(ips, netip.AddrFrom4([4]byte{188, 114, block, offset}))
	}
	return ips
}

func telegramWARPDiscoveryEndpoints(savedEndpoint string, deprioritize map[string]struct{}, retry bool) []string {
	endpoints := warpMultiHostEndpoints(savedEndpoint, deprioritize)
	if retry {
		deferred := slices.IndexFunc(endpoints, func(endpoint string) bool {
			_, slow := deprioritize[endpoint]
			return slow
		})
		if deferred < 0 {
			deferred = len(endpoints)
		}
		slices.Reverse(endpoints[:deferred])
	}
	return endpoints
}
