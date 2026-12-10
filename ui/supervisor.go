package main

import (
	"context"
	"fmt"
	"time"
)

// Сторож движка: если evasion.exe внезапно завершился во время работы (не по
// просьбе пользователя), оболочка поднимает его заново с теми же параметрами.
// Discord при этом не перезапускается. Чтобы не зациклиться на неисправимой
// ошибке, действует предел: reviveLimit подъёмов за reviveWindow.

const (
	reviveLimit  = 3
	reviveWindow = 10 * time.Minute
	reviveDelay  = 3 * time.Second
	reviveTick   = 2 * time.Second
)

// reviveDecision — чистое решение сторожа. history — моменты прошлых подъёмов.
// wait=true — рано (движку дают reviveDelay отпустить драйвер).
func reviveDecision(now, crashedAt time.Time, history []time.Time) (revive, wait bool, recent []time.Time) {
	for _, t := range history {
		if now.Sub(t) < reviveWindow {
			recent = append(recent, t)
		}
	}
	if len(recent) >= reviveLimit {
		return false, false, recent
	}
	if now.Sub(crashedAt) < reviveDelay {
		return false, true, recent
	}
	return true, false, recent
}

func (a *App) superviseEngine(ctx context.Context) {
	ticker := time.NewTicker(reviveTick)
	defer ticker.Stop()
	var history []time.Time
	var reported time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		a.lifecycle.Lock()
		probe := a.updateProbe
		if !a.shuttingDown {
			if cmd := a.engine.takeExpiredStartup(time.Now()); cmd != nil {
				_ = cmd.Process.Kill()
			}
		}
		a.lifecycle.Unlock()
		if probe {
			continue
		}
		crashedAt, _, ok := a.engine.crashInfo()
		if !ok {
			continue
		}
		if !crashedAt.Equal(reported) {
			reported = crashedAt
			// Журнал снимаем сейчас: автоподъём ниже начнёт его заново.
			summary, stack := a.engineCrashDetails()
			go a.autoReport(reportKindEngineCrash, summary, stack)
		}
		revive, wait, recent := reviveDecision(time.Now(), crashedAt, history)
		history = recent
		if wait {
			continue
		}
		a.lifecycle.Lock()
		current, opts, still := a.engine.crashInfo()
		if !still || !current.Equal(crashedAt) || a.shuttingDown || a.updateProbe {
			a.lifecycle.Unlock()
			continue
		}
		if !revive {
			a.engine.giveUp(fmt.Sprintf("Движок не запустился или завершился %d раза за 10 минут — автоподъём приостановлен. Откройте диагностику.", reviveLimit))
			a.lifecycle.Unlock()
			go a.autoReport(reportKindGaveUp, fmt.Sprintf("движок не запустился или завершился %d раза за 10 минут", reviveLimit), "")
			continue
		}
		history = append(history, time.Now())
		err := a.startEngineLocked(opts, true)
		if err == nil {
			a.engine.noteRevived()
		} else {
			a.engine.giveUp("Автоподъём не удался: " + err.Error())
		}
		a.lifecycle.Unlock()
		if err != nil {
			go a.autoReport(reportKindGaveUp, "автоподъём не удался: "+err.Error(), "")
		}
	}
}
