package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"github.com/fitting-1c/evasion/internal/albion"
	"github.com/fitting-1c/evasion/internal/tunnel"
)

// albionTunneled сообщает, идёт ли адрес через туннель: это серверы всех
// регионов Albion, кроме первого, который доступен напрямую.
func albionTunneled(addr netip.Addr) bool {
	region := albion.RegionOf(addr)
	return region != "" && region != albion.Regions()[0].ID
}

// openAlbionWARP поднимает туннель WARP и проверяет, что через него ходит UDP:
// игре нужен именно он, одного рукопожатия WireGuard мало.
func openAlbionWARP(ctx context.Context, dir string, logger *slog.Logger) (*tunnel.Tunnel, error) {
	lastErr := errors.New("туннель WARP не поднялся")
	for _, obfs := range append([]tunnel.Obfuscation{{}}, tunnel.WARPObfuscationProfiles...) {
		tn, err := openWARPTunnelFile(ctx, dir, warpStateFile, warpPortWait, warpReserveBatch, obfs, false, false, nil, logger)
		if err == nil {
			probe, cancel := context.WithTimeout(ctx, 5*time.Second)
			err = tn.ProbeUDP(probe)
			cancel()
			if err == nil {
				return tn, nil
			}
			_ = tn.Close()
			err = fmt.Errorf("туннель поднят, но UDP через него не проходит: %w", err)
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}
