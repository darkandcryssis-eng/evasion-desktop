package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/fitting-1c/evasion/internal/netbind"
	"github.com/fitting-1c/evasion/internal/windivert"
)

// Обход строится под один из двух путей: стороннего VPN нет (всё ведёт сам
// Evasion) или он включён (сервисы идут через VPN, Evasion — резерв). Путь
// выбирается при запуске перехвата, поэтому при включении и выключении VPN
// перехват собирается заново — без перезапуска программы.
const (
	vpnWatchInterval = 3 * time.Second
	// vpnWatchConfirm — столько проверок подряд должны показать новый путь:
	// VPN-клиент меняет маршруты в несколько шагов.
	vpnWatchConfirm = 2
)

// vpnPath — то, от чего зависит сборка перехвата.
type vpnPath struct {
	tunnel   bool
	vpn      uint32
	physical uint32
}

func currentVPNPath() (vpnPath, bool) {
	route, err := netbind.Detect()
	if err != nil {
		return vpnPath{}, false
	}
	p := vpnPath{tunnel: route.Tunnel, physical: route.Physical.Index}
	if route.Tunnel {
		p.vpn = route.Default.Index
	}
	return p, true
}

// watchVPNPath вызывает changed один раз, когда путь устойчиво сменился.
func watchVPNPath(ctx context.Context, detect func() (vpnPath, bool), interval time.Duration, changed func(from, to vpnPath)) {
	start, ok := detect()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var candidate vpnPath
	streak := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		now, read := detect()
		if !read {
			streak = 0
			continue
		}
		if !ok {
			start, ok = now, true
			continue
		}
		if now == start {
			streak = 0
			continue
		}
		if streak == 0 || now != candidate {
			candidate, streak = now, 1
		} else {
			streak++
		}
		if streak >= vpnWatchConfirm {
			changed(start, now)
			return
		}
	}
}

// runInterceptFollowingVPN держит перехват и собирает его заново, когда
// сторонний VPN включён или выключен. Маршрут игры живёт всё это время:
// пересборка не должна рвать игровой туннель.
func runInterceptFollowingVPN(opts interceptOptions) error {
	parent, logger := opts.ctx, opts.logger
	if opts.albionRoute && !opts.cfg.Observe {
		albionCtx, stopAlbion := context.WithCancel(parent)
		wait := startAlbionRoute(albionCtx, defaultStateDir, logger)
		defer func() { stopAlbion(); wait() }()
	}
	opts.albionRoute = false
	for {
		ctx, cancel := context.WithCancel(parent)
		switched := make(chan struct{})
		go watchVPNPath(ctx, currentVPNPath, vpnWatchInterval, func(from, to vpnPath) {
			logVPNSwitch(logger, from, to)
			close(switched)
			cancel()
		})
		opts.ctx = ctx
		err := runIntercept(opts)
		cancel()
		select {
		case <-switched:
		default:
			return err
		}
		if parent.Err() != nil {
			return err
		}
		if err != nil {
			logger.Warn("перехват остановлен с ошибкой при смене пути, собираю заново", "err", err)
		}
		windivert.SetExcludedInterface(0)
	}
}

func logVPNSwitch(logger *slog.Logger, from, to vpnPath) {
	switch {
	case to.tunnel && !from.tunnel:
		logger.Warn("сторонний VPN включён: обход перестраивается, сервисы пойдут через VPN")
	case !to.tunnel && from.tunnel:
		logger.Warn("сторонний VPN выключен: обход перестраивается, сервисы ведёт Evasion")
	default:
		logger.Warn("сетевой путь сменился: обход перестраивается")
	}
}
