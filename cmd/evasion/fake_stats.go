package main

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/fitting-1c/evasion/internal/strategy"
)

const fakeStatsInterval = 5 * time.Minute

// logFakeVariation раз в 5 минут пишет, сколько соединений получили свой
// фейк: так в отчёте видно, что разнообразие фейков работает.
func logFakeVariation(ctx context.Context, logger *slog.Logger) {
	tick := time.NewTicker(fakeStatsInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		conns, hosts, lo, hi := strategy.TakeFakeVariationStats()
		if conns == 0 {
			continue
		}
		logger.Info("ложные пакеты: свой на каждое соединение", "соединений", conns, "разных_имён", hosts, "длина_байт", fmt.Sprintf("%d–%d", lo, hi))
	}
}
