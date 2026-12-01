package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/fitting-1c/evasion/internal/albion"
	"github.com/fitting-1c/evasion/internal/enginelock"
	"github.com/fitting-1c/evasion/internal/gamefilter"
	"github.com/fitting-1c/evasion/internal/gameproxy"
)

const (
	albionRouteRetry    = 15 * time.Second // пауза после неудачного подъёма туннеля
	albionRouteCheck    = 20 * time.Second // период проверки UDP через туннель
	albionRouteProbe    = 5 * time.Second
	albionRouteFailures = 2 // столько проверок подряд без ответа — туннель поднимается заново
	albionRouteIdle     = time.Minute
)

// albionRouteCommand держит маршрут Albion Online: UDP клиента к серверам
// регионов, недоступных напрямую, идёт через туннель WARP, остальной трафик
// игры и машины не меняется. Туннель живёт, только пока запущен клиент.
func albionRouteCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("albion-route", flag.ContinueOnError)
	stateDir := fs.String("state-dir", defaultStateDir, "каталог состояния (устройство WARP)")
	stdinStop := fs.Bool("stop-on-stdin-eof", false, "штатно остановиться, когда закроется stdin")
	jsonOut := fs.Bool("json", false, "машинно-читаемый журнал")
	var exes gameTargets
	fs.Var(&exes, "exe", "полный путь к exe клиента, если он не найден сам; можно повторять")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		return errors.New("маршрут Albion доступен только в Windows")
	}
	if ok, checked := elevated(); checked && !ok {
		return errors.New("нужны права администратора: запустите cmd от имени администратора")
	}
	if *stdinStop {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		go func() {
			_, _ = io.Copy(io.Discard, os.Stdin)
			cancel()
		}()
	}
	lock, err := enginelock.Acquire(enginelock.Options{Path: filepath.Join(*stateDir, "albion-route.lock"), Filter: "albion-route"})
	if err != nil {
		return err
	}
	defer lock.Release()

	logger := newLogger(os.Stderr, *jsonOut)
	logger.Info("маршрут Albion включён: жду запуск клиента")
	for ctx.Err() == nil {
		images := albionRunning(exes)
		if len(images) == 0 {
			albionSleep(ctx, time.Second)
			continue
		}
		if err := albionRouteSession(ctx, *stateDir, exes, images, logger); err != nil {
			logger.Warn("маршрут Albion: повтор после ошибки", "err", err, "через", albionRouteRetry.String())
			albionSleep(ctx, albionRouteRetry)
		}
	}
	return nil
}

// albionRunning возвращает запущенные процессы клиента; заданные вручную exe
// считаются запущенными, пока жив хотя бы один процесс с таким именем.
func albionRunning(exes []string) []string {
	if len(exes) == 0 {
		return gamefilter.RunningImages(albion.ClientExecutables()...)
	}
	names := make([]string, len(exes))
	for i, exe := range exes {
		names[i] = filepath.Base(exe)
	}
	return gamefilter.RunningImages(names...)
}

func albionSleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// albionRouteSession ведёт один запуск клиента: поднимает туннель, держит
// канал и возвращается, когда клиент закрыт, туннель перестал отвечать или
// появился процесс клиента по новому пути.
func albionRouteSession(ctx context.Context, dir string, exes, images []string, logger *slog.Logger) error {
	targets := mergeImages(exes, albionDesyncTargets(images))
	o := gamefilter.Options{Mode: "strong", Protocol: "udp", Executables: targets}
	if err := o.Validate(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	tn, err := openAlbionWARP(ctx, dir, logger)
	if err != nil {
		return fmt.Errorf("WARP недоступен: %w", err)
	}
	defer tn.Close()
	bridge, err := gameproxy.Start(ctx, gameproxy.Options{UDP: true, Owner: gamefilter.NewOwners(o), Route: albionTunneled, ListenUDP: tn.ListenUDP})
	if err != nil {
		return err
	}
	defer bridge.Close()
	logger.Info("маршрут Albion: туннель готов, недоступные регионы идут через WARP", "пир", tn.Endpoint())

	check := time.NewTicker(albionRouteCheck)
	defer check.Stop()
	scan := time.NewTicker(time.Second)
	defer scan.Stop()
	failures := 0
	seen := time.Now()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-bridge.Done():
			if err := bridge.Err(); err != nil {
				return err
			}
			return errors.New("игровой сетевой контур остановился")
		case <-scan.C:
			running := albionRunning(exes)
			if len(running) > 0 {
				seen = time.Now()
			} else if time.Since(seen) >= albionRouteIdle {
				logger.Info("маршрут Albion: клиент закрыт, туннель опущен")
				return nil
			}
			known := func(image string) bool {
				return slices.ContainsFunc(targets, func(t string) bool { return strings.EqualFold(t, image) })
			}
			if !slices.ContainsFunc(running, func(image string) bool { return !known(image) }) {
				continue
			}
			logger.Info("маршрут Albion: найден клиент по новому пути, перезапуск канала")
			return nil
		case <-check.C:
			probe, done := context.WithTimeout(ctx, albionRouteProbe)
			err := tn.ProbeUDP(probe)
			done()
			if err == nil || ctx.Err() != nil {
				failures = 0
				continue
			}
			if failures++; failures >= albionRouteFailures {
				return fmt.Errorf("туннель перестал отвечать: %w", err)
			}
		}
	}
}
