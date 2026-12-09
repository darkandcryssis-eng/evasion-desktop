package main

import (
	"context"
	"log/slog"
	"runtime"
	"time"

	"github.com/fitting-1c/evasion/internal/tunnel"
)

// Строка самочувствия: память, потоки, туннели и загрузка процессора движка.
// По ней в журнале видно, что тормозит у пользователя, без профилировщика.
const (
	healthFirst = time.Minute
	healthEvery = 5 * time.Minute
)

type healthSample struct {
	at  time.Time
	cpu time.Duration
}

// healthFields — поля строки самочувствия. CPU считается от прошлого замера
// и делится на число ядер: 100% значит, что движок занял весь процессор.
func healthFields(prev, cur healthSample, mem *runtime.MemStats, goroutines, tunnels, cpus int) []any {
	fields := []any{
		"память_мб", mem.HeapAlloc >> 20,
		"от_системы_мб", mem.Sys >> 20,
		"сборок_мусора", mem.NumGC,
		"потоков", goroutines,
		"туннелей_warp", tunnels,
	}
	wall := cur.at.Sub(prev.at)
	if wall > 0 && cpus > 0 && cur.cpu >= prev.cpu && !prev.at.IsZero() {
		pct := float64(cur.cpu-prev.cpu) / float64(wall) / float64(cpus) * 100
		fields = append(fields, "процессор_%", float64(int(pct*10))/10)
	}
	return fields
}

func healthNow() healthSample {
	return healthSample{at: time.Now(), cpu: processCPUTime()}
}

func logHealthOnce(prev healthSample, logger *slog.Logger) healthSample {
	cur := healthNow()
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	logger.Info("самочувствие движка", healthFields(prev, cur, &mem, runtime.NumGoroutine(), tunnel.Live(), runtime.NumCPU())...)
	return cur
}

// logHealth пишет строку самочувствия через минуту после запуска и дальше
// раз в every, пока не отменён ctx.
func logHealth(ctx context.Context, logger *slog.Logger, first, every time.Duration) {
	prev := healthNow()
	timer := time.NewTimer(first)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			prev = logHealthOnce(prev, logger)
			timer.Reset(every)
		}
	}
}
