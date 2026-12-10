package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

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

// warpProvenFile — маскировка и адрес, с которыми WARP последним поднялся у
// любого из туннелей (голос, резерв Instagram, игра). Провайдер режет WARP
// одинаково для всех, поэтому остальные туннели начинают с проверенной пары,
// а не перебирают заново все маскировки и порты.
const (
	warpProvenFile = "warp-proven.json"
	warpProvenKeep = 7 * 24 * time.Hour
)

type warpProven struct {
	Profile  string    `json:"profile"`
	Endpoint string    `json:"endpoint"`
	At       time.Time `json:"at"`
}

func loadWARPProven(dir string) (warpProven, bool) {
	var v warpProven
	data, err := os.ReadFile(filepath.Join(dir, warpProvenFile))
	if err != nil || json.Unmarshal(data, &v) != nil || time.Since(v.At) > warpProvenKeep {
		return warpProven{}, false
	}
	// Только готовый адрес Cloudflare «IP:порт»: файл состояния не должен
	// увести туннель на посторонний узел.
	ap, err := netip.ParseAddrPort(v.Endpoint)
	if err != nil || !warpEndpointAddr(ap.Addr()) {
		return warpProven{}, false
	}
	return v, true
}

func saveWARPProven(dir, profile, endpoint string) {
	if data, err := json.Marshal(warpProven{Profile: profile, Endpoint: endpoint, At: time.Now().UTC()}); err == nil {
		_ = os.WriteFile(filepath.Join(dir, warpProvenFile), data, 0o600)
	}
}

// warpEndpointNets — сети, в которых Cloudflare держит узлы WARP.
var warpEndpointNets = []netip.Prefix{
	netip.MustParsePrefix("162.159.192.0/22"),
	netip.MustParsePrefix("188.114.96.0/22"),
}

var (
	warpNetsMu         sync.RWMutex
	extraWARPEndpoints []netip.Prefix
)

func applyWARPEndpointPrefixes(prefixes []string) {
	parsed := make([]netip.Prefix, 0, len(prefixes))
	for _, raw := range prefixes {
		if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
			parsed = append(parsed, p)
		}
	}
	warpNetsMu.Lock()
	extraWARPEndpoints = parsed
	warpNetsMu.Unlock()
}

func warpEndpointAddr(addr netip.Addr) bool {
	for _, n := range warpEndpointNets {
		if n.Contains(addr) {
			return true
		}
	}
	warpNetsMu.RLock()
	extra := extraWARPEndpoints
	warpNetsMu.RUnlock()
	for _, n := range extra {
		if n.Contains(addr) {
			return true
		}
	}
	return false
}

// warpPlan выдаёт попытки подъёма по порядку. Перед каждой маскировкой из
// списка проверяется пара, с которой WARP только что поднялся у другого
// туннеля: она могла появиться, пока этот туннель перебирал свои.
type warpPlan struct {
	dir      string
	profiles []tunnel.Obfuscation
	tried    map[string]bool
	// plain — проверенный адрес, который ещё стоит попробовать без
	// маскировки: сеть могла начать резать маскировку, а не сам адрес, и
	// одна короткая попытка дешевле перебора 41 порта.
	plain string
}

func newWARPPlan(dir, profileFile string) *warpPlan {
	return &warpPlan{dir: dir, profiles: warpUDPProfiles(dir, profileFile), tried: map[string]bool{}}
}

// next возвращает маскировку и, для проверенной пары, единственный адрес
// (пустая строка — обычный перебор портов).
func (p *warpPlan) next() (obfs tunnel.Obfuscation, only string, ok bool) {
	if p.plain != "" {
		endpoint := p.plain
		p.plain = ""
		if key := obfuscationLabel(tunnel.Obfuscation{}) + "|" + endpoint; !p.tried[key] {
			p.tried[key] = true
			return tunnel.Obfuscation{}, endpoint, true
		}
	}
	if proven, found := loadWARPProven(p.dir); found {
		if key := proven.Profile + "|" + proven.Endpoint; !p.tried[key] {
			p.tried[key] = true
			for _, candidate := range append([]tunnel.Obfuscation{{}}, tunnel.WARPObfuscationProfiles...) {
				if obfuscationLabel(candidate) == proven.Profile {
					if candidate != (tunnel.Obfuscation{}) {
						p.plain = proven.Endpoint
					}
					return candidate, proven.Endpoint, true
				}
			}
		}
	}
	if len(p.profiles) == 0 {
		return tunnel.Obfuscation{}, "", false
	}
	obfs, p.profiles = p.profiles[0], p.profiles[1:]
	return obfs, "", true
}

// openUDPWARP поднимает WARP для UDP одного приложения: stateFile — его
// устройство WARP, profileFile — маскировка, с которой туннель встал в прошлый
// раз.
func openUDPWARP(ctx context.Context, dir, stateFile, profileFile string, logger *slog.Logger) (*tunnel.Tunnel, error) {
	lastErr := errors.New("туннель WARP не поднялся")
	var failed []string
	masqueErr := errMasqueSkipped
	tryMasque := func() *tunnel.Tunnel {
		tn, err := openMasqueWARP(ctx, dir, stateFile, logger)
		masqueErr = err
		if err != nil && ctx.Err() == nil {
			logger.Info(warpOwner(stateFile)+": WARP через MASQUE не поднялся", "err", err)
		}
		return tn
	}
	if masqueProven(dir) {
		if tn := tryMasque(); tn != nil {
			return tn, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	var regErr error
	plan := newWARPPlan(dir, profileFile)
	for {
		obfs, only, ok := plan.next()
		if !ok {
			break
		}
		tn, err := openWARPTunnelFile(ctx, dir, stateFile, warpPortWait, warpReserveBatch, obfs, only, true, logger)
		if err == nil {
			_ = os.WriteFile(filepath.Join(dir, profileFile), []byte(obfuscationLabel(obfs)), 0o600)
			saveWARPProven(dir, obfuscationLabel(obfs), tn.Endpoint())
			return tn, nil
		}
		if ctx.Err() != nil {
			return nil, err
		}
		if errors.Is(err, errWARPRegister) {
			regErr = err
			break
		}
		// Проверенная пара — быстрая проба; итог определяет полный перебор.
		if only == "" {
			lastErr = err
			failed = append(failed, obfuscationLabel(obfs))
		}
		// После первой неудачи WireGuard MASQUE пробуется до долгого перебора
		// маскировок: если провайдер режет WireGuard целиком, это быстрее.
		if errors.Is(masqueErr, errMasqueSkipped) {
			if tn := tryMasque(); tn != nil {
				return tn, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
	}
	if errors.Is(masqueErr, errMasqueSkipped) {
		if tn := tryMasque(); tn != nil {
			return tn, nil
		}
	}
	if regErr != nil {
		return nil, fmt.Errorf("%w; %v", regErr, masqueErr)
	}
	return nil, fmt.Errorf("%w (маскировки: %s); %v", lastErr, strings.Join(failed, ", "), masqueErr)
}
