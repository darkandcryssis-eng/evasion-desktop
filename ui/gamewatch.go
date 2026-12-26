package main

import (
	"context"
	"strings"
	"time"
)

// Игровой фильтр «по требованию». Пока ни одна выбранная игра не запущена,
// игровой движок не работает вовсе: перехвата UDP/TCP нет, остальные игры и
// программы не замечают Evasion. Сторож включает фильтр при появлении процесса
// выбранной игры и снимает его через gameLinger после выхода.

const (
	gameWatchTick = 3 * time.Second
	gameLinger    = 20 * time.Second
)

// gamePathKey — путь к файлу в виде, пригодном для сравнения.
func gamePathKey(path string) string {
	return strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
}

// gamesRunning — какие из добавленных игр сейчас запущены. Игра узнаётся по
// полному пути своего файла: чужая программа с тем же именем не считается.
// Только если Windows не отдаёт путь ни одного процесса с таким именем (игру
// закрывает античит), она узнаётся по имени.
func gamesRunning(s GameFilterSettings, names, paths []string) []string {
	live, readable, named := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, p := range paths {
		key := gamePathKey(p)
		live[key] = true
		readable[key[strings.LastIndex(key, "/")+1:]] = true
	}
	for _, n := range names {
		named[strings.ToLower(n)] = true
	}
	var out []string
	for _, exe := range s.Executables {
		key := gamePathKey(exe)
		base := key[strings.LastIndex(key, "/")+1:]
		if live[key] || (named[base] && !readable[base]) {
			out = append(out, exe)
		}
	}
	return out
}

// Отсеиваем посторонние процессы до запроса полного пути у Windows.
func gameProcessMatcher(executables []string) func(string) bool {
	names := make(map[string]bool, len(executables))
	for _, exe := range executables {
		key := gamePathKey(exe)
		names[key[strings.LastIndex(key, "/")+1:]] = true
	}
	return func(name string) bool { return names[strings.ToLower(name)] }
}

// runningGames читает процессы Windows и возвращает запущенные игры из списка.
func runningGames(s GameFilterSettings) ([]string, error) {
	if len(s.Executables) == 0 {
		return nil, nil
	}
	names, paths, err := runningProcesses(gameProcessMatcher(s.Executables))
	if err != nil {
		return nil, err
	}
	return gamesRunning(s, names, paths), nil
}

// Для ручного выбора игры нужны пути всех доступных процессов.
func runningProcessPaths() ([]string, error) {
	_, paths, err := runningProcesses(nil)
	return paths, err
}

// gameWatchStep — чистое решение сторожа: start — поднять фильтр, stop — снять.
// lastSeen — когда игру видели в последний раз.
func gameWatchStep(now time.Time, armed, present, engineUp bool, lastSeen time.Time) (start, stop bool) {
	if !armed {
		return false, false
	}
	if present {
		return !engineUp, false
	}
	return false, engineUp && now.Sub(lastSeen) >= gameLinger
}

func (a *App) watchGames(ctx context.Context) {
	ticker := time.NewTicker(gameWatchTick)
	defer ticker.Stop()
	var lastSeen time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if !a.gameArmed.Load() {
			continue
		}
		l, err := resolveLayout()
		if err != nil {
			continue
		}
		a.gameMu.Lock()
		settings, err := readGameSettings(l.Base)
		a.gameMu.Unlock()
		if err != nil || settings.Mode == "off" || !settings.OnDemand {
			continue
		}
		games, err := runningGames(settings)
		if err != nil {
			continue
		}
		now := time.Now()
		present := len(games) > 0
		if present {
			lastSeen = now
		}
		phase, _, pid, args := a.games.gameRun()
		// A game started by an added launcher keeps the filter on after the
		// launcher itself has exited.
		if !present && phase == phaseRunning {
			_, mode, protocol := readGameRunArgs(args)
			if snap, ok := readGameSnapshot(l.Base, pid, mode, protocol, now); ok && len(snap.Targets) > 0 {
				present = true
				lastSeen = now
			}
		}
		if phase == phaseStarting || phase == phaseStopping {
			continue
		}
		start, stop := gameWatchStep(now, true, present, phase == phaseRunning, lastSeen)
		if !start && !stop {
			continue
		}
		a.lifecycle.Lock()
		currentPhase, _, currentPID, _ := a.games.gameRun()
		if a.gameArmed.Load() && !a.shuttingDown && phase == currentPhase && pid == currentPID {
			if start {
				_ = a.startGameFilterLocked()
			} else {
				_ = a.games.stop()
			}
		}
		a.lifecycle.Unlock()
	}
}
