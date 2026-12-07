package main

import (
	"context"
	"log/slog"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/fitting-1c/evasion/internal/config"
	"github.com/fitting-1c/evasion/internal/hops"
	"github.com/fitting-1c/evasion/internal/windivert"
	"github.com/fitting-1c/evasion/internal/wssize"
)

// activeClamp — работающий зажим окна; наблюдатель входящих RST сообщает ему
// о сбросах. nil, когда --wssize не задан.
var activeClamp atomic.Pointer[wssize.Clamp]

var wssizeFilter = "inbound and tcp and tcp.Syn and tcp.Ack and !tcp.Rst and " +
	makePortPredicate("tcp.SrcPort", interceptPortList)

// startWSSize перехватывает входящие SYN-ACK и занижает в них окно до window
// байт. При заданном радиусе зажимаются только адреса, которые кэш имён уже
// связал с доменом радиуса: первое соединение с новым адресом идёт без зажима.
// Возвращает функцию остановки; без --wssize или вне Windows ничего не делает.
func startWSSize(ctx context.Context, window int, domainSet *config.DomainSet, logger *slog.Logger) func() {
	if window <= 0 {
		return func() {}
	}
	if runtime.GOOS != "windows" {
		logger.Warn("--wssize поддерживается только на Windows, зажим окна выключен")
		return func() {}
	}
	handle, err := windivert.Open(wssizeFilter)
	if err != nil {
		logger.Warn("зажим окна недоступен", "ошибка", err)
		return func() {}
	}
	clamp := wssize.New(uint16(window), func(addr netip.Addr) bool {
		if domainSet.Empty() {
			return true
		}
		name, ok := hops.DefaultNames.Name(addr)
		return ok && domainSet.Matches("", name)
	})
	activeClamp.Store(clamp)

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = handle.Close() }()
		defer func() {
			// Закрытый дескриптор отпускает трафик мимо зажима: паника
			// выключает приём, а не связь.
			if r := recover(); r != nil {
				logger.Error("зажим окна упал и выключен", "panic", r)
			}
		}()
		for {
			p, err := handle.Recv()
			if err != nil {
				return
			}
			clamp.Apply(p.Data)
			if err := handle.Send(p); err != nil {
				logger.Debug("зажим окна: пакет не возвращён", "ошибка", err)
			}
		}
	}()
	logger.Info("зажим окна SYN-ACK включён", "окно", window)

	var once sync.Once
	stop := func() {
		once.Do(func() {
			activeClamp.CompareAndSwap(clamp, nil)
			_ = handle.Close()
			<-done
		})
	}
	unwatch := context.AfterFunc(ctx, stop)
	return func() {
		unwatch()
		stop()
	}
}
