package main

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"

	"github.com/fitting-1c/evasion/internal/albion"
	"github.com/fitting-1c/evasion/internal/tunnel"
)

// albionTunneled сообщает, идёт ли адрес через туннель: это серверы всех
// регионов Albion, кроме первого, который доступен напрямую.
func albionTunneled(addr netip.Addr) bool {
	region := albion.RegionOf(addr)
	return region != "" && region != albion.Regions()[0].ID
}

// openAlbionWARP поднимает WARP для игрового UDP. Порт считается рабочим,
// только если через него проходит двусторонний UDP, а не одно рукопожатие:
// иначе перебор остановился бы на порту, который игру не пропускает.
func openAlbionWARP(ctx context.Context, dir string, logger *slog.Logger) (*tunnel.Tunnel, error) {
	lastErr := errors.New("туннель WARP не поднялся")
	for _, obfs := range append([]tunnel.Obfuscation{{}}, tunnel.WARPObfuscationProfiles...) {
		tn, err := openWARPTunnelFile(ctx, dir, warpStateFile, warpPortWait, warpReserveBatch, obfs, false, false, true, nil, logger)
		if err == nil {
			return tn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}
