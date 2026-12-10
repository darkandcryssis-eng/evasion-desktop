package main

import (
	"context"
	"log/slog"
	"runtime"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/dnsshield"
	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/dnsfix"
	"github.com/fitting-1c/evasion/internal/windivert"
)

// youtubeDNSFilter — исходящие DNS-запросы по UDP. Свои же подменённые ответы
// входящие и сюда не попадают; локальные резолверы (127.0.0.1) не трогаем.
const youtubeDNSFilter = "outbound and udp and udp.DstPort == 53 and not loopback and not impostor"

// youtubeDNSPriority — раньше прочих обработчиков: запрос забирается до того,
// как уйдёт провайдеру.
const youtubeDNSPriority = 900

// youtubeDNSFix включает подмену DNS для YouTube один раз на сеть: когда
// автоподбор видит, что YouTube не открывается только из-за DNS провайдера.
type youtubeDNSFix struct {
	ctx    context.Context
	logger *slog.Logger

	mu   sync.Mutex
	on   bool
	stop func()
}

// enable поднимает подмену. true — подмена работает (включена сейчас или раньше).
func (y *youtubeDNSFix) enable() bool {
	y.mu.Lock()
	defer y.mu.Unlock()
	if y.on {
		return false // уже включена: значит, DNS не виноват или DoH тоже закрыт
	}
	if runtime.GOOS != "windows" {
		return false
	}
	handle, err := windivert.OpenPriority(youtubeDNSFilter, youtubeDNSPriority)
	if err != nil {
		y.logger.Warn("YouTube: провайдер не отдаёт адреса, а подмену DNS включить не удалось", "err", err)
		y.on = true
		return false
	}
	var sendMu sync.Mutex
	send := func(p capture.Packet) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		return handle.Send(p)
	}
	resolver := &dnsfix.Resolver{Exchange: dnsshield.Default.Exchange}
	fixer := &dnsfix.Fixer{
		Match:    dnsfix.YouTube,
		Resolver: resolver,
		Send:     send,
		Logger:   y.logger,
		Inbound: func(reinject any) (any, bool) {
			addr, ok := reinject.(windivert.Address)
			if !ok {
				return nil, false
			}
			return addr.Inbound(), true
		},
	}
	ctx, cancel := context.WithCancel(y.ctx)
	var once sync.Once
	closeHandle := func() { once.Do(func() { _ = handle.Close() }) }
	stopWatch := context.AfterFunc(ctx, closeHandle)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			pkt, err := handle.Recv()
			if err != nil {
				return
			}
			if !fixer.Handle(ctx, pkt) {
				if err := send(pkt); err != nil {
					y.logger.Warn("DNS YouTube: запрос не пропущен", "err", err)
				}
			}
		}
	}()
	// Прогрев: главные адреса YouTube готовы до первого запроса браузера.
	go func() {
		for _, name := range []string{"www.youtube.com", "youtube.com", "i.ytimg.com", "redirector.googlevideo.com", "youtubei.googleapis.com", "yt3.ggpht.com"} {
			wctx, wcancel := context.WithTimeout(ctx, 5*time.Second)
			_, _ = resolver.Resolve(wctx, name)
			wcancel()
		}
	}()
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		var last int64
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			answered, late, failures := fixer.Stats()
			if answered != last {
				y.logger.Info("DNS YouTube: адреса через DoH", "подменено", answered, "ушло_провайдеру", late, "отказов_DoH", failures)
				last = answered
			}
		}
	}()
	flushDNSCache()
	y.on = true
	y.stop = func() {
		cancel()
		stopWatch()
		closeHandle()
		<-done
	}
	y.logger.Warn("YouTube: провайдер не отдаёт адреса YouTube через свой DNS — Evasion берёт их через DNS-over-HTTPS")
	return true
}

func (y *youtubeDNSFix) close() {
	y.mu.Lock()
	stop := y.stop
	y.stop = nil
	y.on = false
	y.mu.Unlock()
	if stop != nil {
		stop()
	}
}
