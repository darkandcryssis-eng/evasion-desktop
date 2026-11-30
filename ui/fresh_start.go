package main

import (
	"os"
	"path/filepath"
	"strings"
)

// После обновления Evasion начинает с чистого листа: всё, что движок выучил и
// накопил прошлой версией (выбранные способы обхода, ротации, кэш маршрутов
// Telegram, журналы событий), удаляется — старые выводы о сети не мешают новой
// логике. Настройки пользователя и то, без чего что-то сломается, остаются:
// параметры запуска и сервисов, свои IP, профиль маршрута игр, регистрация
// WARP, журнал системных изменений (по нему снимаются правки hosts), отчёты,
// очередь отчётов, распакованные WinDivert и xray.

const installedVersionFile = "installed-version"

// freshStateKeep — файлы state\, которые переживают обновление.
var freshStateKeep = map[string]bool{
	"warp.json":               true,
	"warp-telegram.json":      true,
	"warp-telegram-obfs.json": true,
	"system.json":             true,
	"engine.lock":             true,
}

// freshTopRemove — выученные и накопленные файлы в корне папки данных.
func freshTopRemove(name string) bool {
	switch name {
	case "crash.log", "crash.previous.log", "telegram-disconnects.jsonl", "session.json":
		return true
	}
	return strings.HasPrefix(name, "telegram-routes-") && strings.HasSuffix(name, ".json") ||
		strings.HasPrefix(name, "youtube-profile-") && strings.HasSuffix(name, ".json")
}

func cleanAfterUpdate() { cleanDataAfterUpdate(dataDir(), appVersion) }

// cleanDataAfterUpdate чистит папку данных, если версия сменилась. true —
// чистка была. Ошибки удаления отдельных файлов (файл занят) не мешают
// запуску: такой файл просто останется.
func cleanDataAfterUpdate(dir, version string) bool {
	if version == "" || version == "dev" {
		return false
	}
	marker := filepath.Join(dir, installedVersionFile)
	if prev, err := os.ReadFile(marker); err == nil && strings.TrimSpace(string(prev)) == version {
		return false
	}
	if entries, err := os.ReadDir(filepath.Join(dir, "state")); err == nil {
		for _, e := range entries {
			if !freshStateKeep[e.Name()] {
				_ = os.RemoveAll(filepath.Join(dir, "state", e.Name()))
			}
		}
	}
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && freshTopRemove(e.Name()) {
				_ = os.Remove(filepath.Join(dir, e.Name()))
			}
		}
	}
	_ = os.RemoveAll(filepath.Join(dir, "game-runtime", "state"))
	if err := os.MkdirAll(dir, 0o755); err == nil {
		_ = os.WriteFile(marker, []byte(version+"\n"), 0o644)
	}
	return true
}
