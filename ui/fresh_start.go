package main

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

// При обычном запуске другой версии Evasion начинает с чистого листа: папка данных
// (%LOCALAPPDATA%\Evasion) очищается от файлов прошлой версии — журналы, кэши,
// диагностика, старый config.json, игровая копия движка; runtime\
// распаковывается заново. Остаются настройки пользователя и то, что программа
// выучила про эту сеть: параметры запуска, прокси Telegram (его секрет уже
// вписан в Telegram), согласие на отчёты и их очередь, свои IP, устройства
// WARP, рабочие адреса и способы обхода, журнал системных изменений (по нему
// снимаются правки hosts).

const installedVersionFile = "installed-version"

// freshStateKeep — файлы state\, которые переживают обновление.
var freshStateKeep = map[string]bool{
	// Устройства WARP и то, с какой маскировкой и на каком адресе туннель
	// поднимался: без этого после обновления голос Discord, звонки Telegram и
	// резерв Instagram/Threads заново регистрируются и перебирают все порты.
	"warp-albion.json":           true,
	"albion-warp-profile":        true,
	"warp-discord-voice.json":    true,
	"warp-discord-voice-2.json":  true,
	"discord-voice-warp-profile": true,
	"warp-meta.json":             true,
	"warp-meta-profile":          true,
	"warp-meta-hosts.json":       true,
	"warp-telegram.json":         true,
	"warp-telegram-obfs.json":    true,
	"warp-proven.json":           true,
	// Запас устройств WARP и файл WireGuard владельца: на них туннель
	// поднимается, если Cloudflare перестанет регистрировать устройства.
	"warp-pool":             true,
	"warp-import.conf":      true,
	"warp-import.conf.used": true,
	// Токен команды Cloudflare Zero Trust, по которому регистрируются
	// устройства, не зависящие от бесплатного WARP.
	"warp-team-token.txt":      true,
	"warp-team-token.txt.used": true,
	// Устройства MASQUE (запасной транспорт WARP) и отметка, что он работает.
	"warp-albion-masque.json":          true,
	"warp-discord-voice-masque.json":   true,
	"warp-discord-voice-2-masque.json": true,
	"warp-meta-masque.json":            true,
	"warp-telegram-masque.json":        true,
	"warp-masque-proven":               true,
	// Рабочие адреса Discord и превью YouTube: без них после обновления клиент
	// Discord уходит на замороженный адрес и виснет на проверке обновлений, а
	// превью пусты, пока адрес не подобран заново.
	discordAddrFile:           true,
	"youtube-image-addr.json": true,
	// Выученные способы обхода: какая стратегия проходит в этой сети для
	// Discord, Instagram, Telegram и YouTube. Записи привязаны к отпечатку
	// сети, а стратегию, которой в новой версии нет, движок пропускает. Без
	// них после обновления всё подбирается заново и первые минуты срывается.
	"rotation.json":           true,
	"evolved.json":            true,
	"telegram_rotation.json":  true,
	"youtube-known-good.json": true,
	"system.json":             true,
	"engine.lock":             true,
	"engine.lock.guard":       true,
}

// freshRuntimeKeep — что остаётся в runtime\: WinDivert (драйвер может быть
// загружен). Остальное распакуется заново.
var freshRuntimeKeep = map[string]bool{
	payloadDivertDLL: true, payloadDivertSys: true, payloadDivertLic: true,
}

// freshTopKeep — что в корне папки данных переживает обновление: настройки
// пользователя и то, без чего что-то сломается (секрет прокси Telegram уже
// вписан в Telegram, согласие на отчёты, свои IP).
// Всё остальное — выученное и накопленное — удаляется.
var freshTopKeep = map[string]bool{
	installedVersionFile:    true,
	"launch-settings.json":  true,
	"telegram-proxy.json":   true,
	"network-settings.json": true,
	"game-filter.json":      true,
	"yandex-music.json":     true,
	discordPresenceFile:     true,
	"fake-payloads.json":    true, // пресеты фейка, добавленные пользователем
	customIPsFile:           true,
	"reports":               true,
	"runtime":               true, // распаковывается заново; WinDivert64.sys занят драйвером
	"state":                 true, // чистится по freshStateKeep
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
	sweepUpdateLeftovers(exe, time.Now())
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

// staleUpdateAge — возраст, после которого папка загрузки обновления считается
// брошенной: загрузка и проверка новой копии укладываются в минуты.
const staleUpdateAge = time.Hour

// sweepUpdateLeftovers убирает рядом с Evasion.exe то, что осталось от
// оборванных обновлений: брошенные папки загрузки и резервную копию без
// хозяина. Пока рядом есть свежая папка загрузки, обновление может ещё идти,
// и резервная копия нужна ему для отката.
func sweepUpdateLeftovers(exe string, now time.Time) {
	if exe == "" {
		return
	}
	dir := filepath.Dir(exe)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	pending := false
	for _, e := range entries {
		if !e.IsDir() || !isUpdateStageName(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil || now.Sub(info.ModTime()) < staleUpdateAge || os.RemoveAll(filepath.Join(dir, e.Name())) != nil {
			pending = true
		}
	}
	if pending {
		return
	}
	// Работающий наблюдатель обновления запущен из .old: Windows не даст
	// удалить его файл, и откат останется возможен.
	for _, suffix := range []string{".old", ".old" + updateVerifiedSuffix, ".new"} {
		_ = os.Remove(exe + suffix)
	}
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
