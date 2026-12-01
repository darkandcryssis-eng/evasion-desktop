package main

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/fitting-1c/evasion/internal/albion"
	"github.com/fitting-1c/evasion/internal/tunnel"
)

// albionTunneled сообщает, идёт ли адрес через туннель: это серверы всех
// регионов Albion, кроме первого, который доступен напрямую.
func albionTunneled(addr netip.Addr) bool {
	region := albion.RegionOf(addr)
	return region != "" && region != albion.Regions()[0].ID
}

// albionWARPProfileFile хранит имя маскировки, с которой WARP поднялся в
// прошлый раз: с неё начинается следующий подъём, и переподключение посреди
// игры не тратит время на профили, которые провайдер режет.
const albionWARPProfileFile = "albion-warp-profile"

func albionWARPProfiles(dir string) []tunnel.Obfuscation {
	profiles := append([]tunnel.Obfuscation{{}}, tunnel.WARPObfuscationProfiles...)
	saved, err := os.ReadFile(filepath.Join(dir, albionWARPProfileFile))
	if err != nil {
		return profiles
	}
	name := strings.TrimSpace(string(saved))
	for i, p := range profiles {
		if obfuscationLabel(p) == name {
			return append([]tunnel.Obfuscation{p}, append(profiles[:i:i], profiles[i+1:]...)...)
		}
	}
	return profiles
}

// openAlbionWARP поднимает WARP для игрового UDP. Порт считается рабочим,
// только если через него проходит двусторонний UDP, а не одно рукопожатие:
// иначе перебор остановился бы на порту, который игру не пропускает.
func openAlbionWARP(ctx context.Context, dir string, logger *slog.Logger) (*tunnel.Tunnel, error) {
	lastErr := errors.New("туннель WARP не поднялся")
	for _, obfs := range albionWARPProfiles(dir) {
		tn, err := openWARPTunnelFile(ctx, dir, warpStateFile, warpPortWait, warpReserveBatch, obfs, false, false, true, nil, logger)
		if err == nil {
			_ = os.WriteFile(filepath.Join(dir, albionWARPProfileFile), []byte(obfuscationLabel(obfs)), 0o600)
			return tn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}
