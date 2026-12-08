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
	"github.com/fitting-1c/evasion/internal/iplist"
	"github.com/fitting-1c/evasion/internal/tunnel"
)

// albionTunneled сообщает, идёт ли адрес через туннель: это серверы всех
// регионов Albion, кроме первого, который доступен напрямую.
func albionTunneled(addr netip.Addr) bool {
	region := albion.RegionOf(addr)
	return region != "" && region != albion.Regions()[0].ID
}

// albionWARPStateFile — отдельное устройство WARP для игры. С общим ключом
// два туннеля (игра и резерв сайтов основного обхода) отбирали бы сессию
// друг у друга.
const albionWARPStateFile = "warp-albion.json"

// albionRouteFilter — фильтр WinDivert: только UDP к подсетям регионов,
// которые идут через туннель. Остальной трафик машины канал не трогает.
func albionRouteFilter() string {
	var subnets []string
	for _, r := range albion.Regions()[1:] {
		subnets = append(subnets, r.Subnet)
	}
	set, err := iplist.Parse(strings.Join(subnets, "\n"))
	if err != nil || set.DestinationFilter() == "" {
		return "false"
	}
	return "udp and " + set.DestinationFilter()
}

// albionWARPProfileFile хранит имя маскировки, с которой WARP поднялся в
// прошлый раз: с неё начинается следующий подъём, и переподключение посреди
// игры не тратит время на профили, которые провайдер режет.
const albionWARPProfileFile = "albion-warp-profile"

func albionWARPProfiles(dir string) []tunnel.Obfuscation {
	return warpUDPProfiles(dir, albionWARPProfileFile)
}

func warpUDPProfiles(dir, file string) []tunnel.Obfuscation {
	profiles := append([]tunnel.Obfuscation{{}}, tunnel.WARPObfuscationProfiles...)
	saved, err := os.ReadFile(filepath.Join(dir, file))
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
	return openUDPWARP(ctx, dir, albionWARPStateFile, albionWARPProfileFile, logger)
}

// openUDPWARP поднимает WARP для UDP одного приложения: stateFile — его
// устройство WARP, profileFile — маскировка, с которой туннель встал в прошлый
// раз.
func openUDPWARP(ctx context.Context, dir, stateFile, profileFile string, logger *slog.Logger) (*tunnel.Tunnel, error) {
	lastErr := errors.New("туннель WARP не поднялся")
	for _, obfs := range warpUDPProfiles(dir, profileFile) {
		tn, err := openWARPTunnelFile(ctx, dir, stateFile, warpPortWait, warpReserveBatch, obfs, true, logger)
		if err == nil {
			_ = os.WriteFile(filepath.Join(dir, profileFile), []byte(obfuscationLabel(obfs)), 0o600)
			return tn, nil
		}
		lastErr = err
		if ctx.Err() != nil || errors.Is(err, errWARPRegister) {
			break
		}
	}
	return nil, lastErr
}
