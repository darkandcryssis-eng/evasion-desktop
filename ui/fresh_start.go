package main

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// При обычном запуске другой версии Evasion начинает с чистого листа: папка данных
// (%LOCALAPPDATA%\Evasion) очищается от всего, что прошлая версия выучила и
// накопила — выбранные способы обхода, ротации, кэши маршрутов, журналы, старый
// config.json, игровая копия движка. Остаются только настройки пользователя и
// то, без чего что-то сломается: параметры запуска, прокси Telegram (его секрет
// уже вписан в Telegram), согласие на отчёты и их очередь, свои IP, профиль
// маршрута игр, регистрация WARP и журнал системных изменений (по нему
// снимаются правки hosts). runtime\ распаковывается заново.

const installedVersionFile = "installed-version"

// freshStateKeep — файлы state\, которые переживают обновление.
var freshStateKeep = map[string]bool{
	"warp.json":               true,
	"warp-telegram.json":      true,
	"warp-telegram-obfs.json": true,
	"warp-reserve-obfs.json":  true,
	"system.json":             true,
	"engine.lock":             true,
	"engine.lock.guard":       true,
}

// freshRuntimeKeep — что остаётся в runtime\: WinDivert (драйвер может быть
// загружен) и xray (в пакет не входит). Остальное распакуется заново.
var freshRuntimeKeep = map[string]bool{
	payloadDivertDLL: true, payloadDivertSys: true, payloadDivertLic: true,
	payloadXray: true, payloadXrayLicense: true,
}

// freshTopKeep — что в корне папки данных переживает обновление: настройки
// пользователя и то, без чего что-то сломается (секрет прокси Telegram уже
// вписан в Telegram, согласие на отчёты, свои IP, профиль маршрута игр).
// Всё остальное — выученное и накопленное — удаляется.
var freshTopKeep = map[string]bool{
	installedVersionFile:         true,
	"launch-settings.json":       true,
	"telegram-proxy.json":        true,
	"network-settings.json":      true,
	"game-filter.json":           true,
	"yandex-music.json":          true,
	customIPsFile:                true,
	gameRouteFile:                true,
	gameRouteFile + ".info.json": true,
	"reports":                    true,
	"runtime":                    true, // распаковывается заново; WinDivert64.sys занят драйвером
	"state":                      true, // чистится по freshStateKeep
}

func cleanAfterUpdate() {
	exe, _ := currentExecutable()
	cleanStartupData(dataDir(), appVersion, exe, os.Args[1:])
}

func cleanStartupData(dir, version, exe string, args []string) bool {
	if slices.Contains(args, updateRolledBackFlag) {
		return false
	}
	if exe != "" {
		if stage := updateReadyDir(exe, args, ""); stage != "" {
			if info, err := os.Lstat(stage); err == nil && info.IsDir() {
				// The candidate may still roll back. The watcher records the accepted version.
				return false
			}
		}
	}
	cleanVerifiedUpdateBackup(exe)
	return cleanDataAfterUpdate(dir, version, exe)
}

// cleanDataAfterUpdate чистит папку данных, если версия сменилась. true —
// чистка была. Ошибки удаления отдельных файлов (файл занят) не мешают
// запуску: такой файл просто останется.
func cleanDataAfterUpdate(dir, version, exe string) bool {
	if version == "" || version == "dev" {
		return false
	}
	marker := filepath.Join(dir, installedVersionFile)
	if prev, err := os.ReadFile(marker); err == nil && strings.TrimSpace(string(prev)) == version {
		return false
	}
	exeDir := dir
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		exeDir = resolved
	}
	if exe != "" {
		if resolved, err := filepath.EvalSymlinks(filepath.Dir(exe)); err == nil {
			exe = filepath.Join(resolved, filepath.Base(exe))
		}
	}
	if entries, err := os.ReadDir(filepath.Join(dir, "state")); err == nil {
		for _, e := range entries {
			if !freshStateKeep[e.Name()] {
				_ = os.RemoveAll(filepath.Join(dir, "state", e.Name()))
			}
		}
	}
	if entries, err := os.ReadDir(filepath.Join(dir, "runtime")); err == nil {
		for _, e := range entries {
			if !freshRuntimeKeep[e.Name()] {
				_ = os.RemoveAll(filepath.Join(dir, "runtime", e.Name()))
			}
		}
	}
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if !freshTopKeep[e.Name()] && !isUpdateStageName(e.Name()) && !isInstalledExecutable(exeDir, e.Name(), exe) {
				_ = os.RemoveAll(filepath.Join(dir, e.Name()))
			}
		}
	}
	_ = writeInstalledVersion(dir, version)
	return true
}

func writeInstalledVersion(dir, version string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "installed-version-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(version + "\n")
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, installedVersionFile))
}

func isInstalledExecutable(dir, name, exe string) bool {
	if exe == "" {
		return false
	}
	p := filepath.Join(dir, name)
	if runtime.GOOS == "windows" {
		p, exe = strings.ToLower(p), strings.ToLower(exe)
	}
	return p == exe || p == exe+".old" || p == exe+".new" || p == exe+".old"+updateVerifiedSuffix
}
