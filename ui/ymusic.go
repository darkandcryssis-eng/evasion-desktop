//go:build ymusic

package main

// Вкладка «Музыка»: обход цензуры в десктопной Яндекс Музыке.
//
// Работу делает встроенное ядро F_ckCensor (internal/fkc, MIT, © S4YN3X): патч
// встраивает скрипт в Яндекс Музыку, а Evasion держит локальный сервер, через
// который скрипт узнаёт, включена ли подмена, и сообщает, что играет. Пока
// Evasion запущен и модуль включён — треки играют без цензуры; закрыли Evasion
// или выключили модуль — Яндекс Музыка играет обычные версии.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	fkcapp "github.com/fitting-1c/evasion-ui/internal/fkc/app"
	fkcassets "github.com/fitting-1c/evasion-ui/internal/fkc/assets"
	"github.com/fitting-1c/evasion-ui/internal/fkc/ipc"
	"github.com/fitting-1c/evasion-ui/internal/fkc/store"
	"github.com/fitting-1c/evasion-ui/internal/fkc/winutil"
	"github.com/fitting-1c/evasion-ui/internal/fkc/ym"
	wr "github.com/wailsapp/wails/v2/pkg/runtime"
)

// fkcVersion — версия встроенного ядра F_ckCensor (для его статистики и окна «о программе»).
const fkcVersion = "v2.3.9+evasion"

// errStandaloneFKC — отдельная программа F_ckCensor уже запущена и держит связь с патчем.
var errStandaloneFKC = errors.New("запущена другая программа подмены треков в Яндекс Музыке — закройте её, чтобы Evasion взял работу на себя")

type ymusicSettings struct {
	Enabled bool `json:"enabled"`
}

type ymusicModule struct {
	mu      sync.Mutex
	core    *fkcapp.App
	stopIPC func()
	lock    func()
	running bool
	err     string
}

// YandexMusicView — состояние вкладки «Музыка».
type YandexMusicView struct {
	// Available — Яндекс Музыка для этой системы выпускается (Windows, macOS)
	Available bool `json:"available"`
	// Enabled — модуль включён пользователем (запускается вместе с Evasion)
	Enabled bool `json:"enabled"`
	// Running — Evasion сейчас обслуживает патч
	Running bool `json:"running"`
	// Standalone — мешает отдельно запущенная программа F_ckCensor
	Standalone bool   `json:"standalone"`
	Error      string `json:"error"`
	// State — состояние ядра F_ckCensor (fkcapp.State); nil, пока модуль ни разу не включали
	State any    `json:"state"`
	Repo  string `json:"repo"`
	// YMDir — где найдена Яндекс Музыка, пока ядро не запущено (State == nil):
	// вкладка показывает папку сразу, ещё до включения модуля.
	YMDir string `json:"ymDir"`
}

func ymusicSettingsPath() string { return filepath.Join(dataDir(), "yandex-music.json") }

func readYMusicSettings() ymusicSettings {
	var s ymusicSettings
	if b, err := os.ReadFile(ymusicSettingsPath()); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

func writeYMusicSettings(s ymusicSettings) error {
	if err := os.MkdirAll(dataDir(), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(ymusicSettingsPath(), b)
}

func ymusicAvailable() bool { return runtime.GOOS == "windows" || runtime.GOOS == "darwin" }

// ensureCore создаёт ядро один раз за жизнь процесса: оно следит за файлами клиента
// и держит историю, а связь с патчем (локальный сервер) поднимается и снимается отдельно.
func (m *ymusicModule) ensureCore(onShow func()) *fkcapp.App {
	if m.core == nil {
		store.MigrateLegacy()
		m.core = fkcapp.New(fkcVersion, string(fkcassets.InjectJS), store.Open())
		m.core.OnShowWindow = onShow
	}
	return m.core
}

// start поднимает связь с патчем. Вызывать под m.mu.
func (m *ymusicModule) start(onShow func()) error {
	if m.running {
		return nil
	}
	release, ok := acquireFKCInstance()
	if !ok {
		return errStandaloneFKC
	}
	core := m.ensureCore(onShow)
	// Патч прежней версии (под старым названием) ищет ipc.json в старой папке
	var mirrors []string
	if core.PatchState() == fkcapp.PatchOK {
		store.RemoveLegacy()
	} else {
		mirrors = append(mirrors, store.LegacyDir())
	}
	stop, err := ipc.Serve(store.Dir(), core, mirrors...)
	if err != nil {
		release()
		return fmt.Errorf("связь с яндекс музыкой: %w", err)
	}
	m.stopIPC, m.lock, m.running = stop, release, true
	return nil
}

// stop снимает связь с патчем: Яндекс Музыка играет обычные версии. Вызывать под m.mu.
func (m *ymusicModule) stop() {
	if !m.running {
		return
	}
	if m.stopIPC != nil {
		m.stopIPC()
	}
	if m.lock != nil {
		m.lock()
	}
	m.stopIPC, m.lock, m.running = nil, nil, false
}

func (a *App) ymusicShow() {
	a.showWindow()
	if a.ctx != nil {
		wr.EventsEmit(a.ctx, "evasion:navigate", "Музыка")
	}
}

// restoreYandexMusic включает модуль при запуске Evasion, если пользователь его включил.
func (a *App) restoreYandexMusic() {
	if !ymusicAvailable() || !readYMusicSettings().Enabled {
		return
	}
	a.ymusic.mu.Lock()
	defer a.ymusic.mu.Unlock()
	if err := a.ymusic.start(a.ymusicShow); err != nil {
		a.ymusic.err = err.Error()
	}
}

func (a *App) stopYandexMusic() {
	a.ymusic.mu.Lock()
	defer a.ymusic.mu.Unlock()
	a.ymusic.stop()
}

// GetYandexMusic — состояние вкладки «Музыка».
func (a *App) GetYandexMusic() YandexMusicView {
	a.ymusic.mu.Lock()
	defer a.ymusic.mu.Unlock()
	v := YandexMusicView{
		Available: ymusicAvailable(),
		Enabled:   readYMusicSettings().Enabled,
		Running:   a.ymusic.running,
		Error:     a.ymusic.err,
		Repo:      fkcapp.RepoURL,
	}
	v.Standalone = v.Enabled && !v.Running && a.ymusic.err == errStandaloneFKC.Error()
	if a.ymusic.core != nil {
		v.State = a.ymusic.core.Snapshot()
	} else if v.Available {
		v.YMDir = detectYMDir()
	}
	return v
}

// detectYMDir ищет Яндекс Музыку так же, как ядро F_ckCensor, но без его запуска:
// папка из настроек F_ckCensor (state.json, только чтение), иначе стандартные места.
func detectYMDir() string {
	var st struct {
		Settings struct {
			YMDir string `json:"ymDir"`
		} `json:"settings"`
	}
	if b, err := os.ReadFile(filepath.Join(store.Dir(), "state.json")); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	if ym.Valid(st.Settings.YMDir) {
		return st.Settings.YMDir
	}
	dir, _ := ym.FindDir()
	return dir
}

// coreForAction — ядро для кнопок вкладки. Пока запущена отдельная программа
// F_ckCensor, ядро не создаём: две копии писали бы в одни и те же файлы.
func (a *App) coreForAction() (*fkcapp.App, error) {
	a.ymusic.mu.Lock()
	defer a.ymusic.mu.Unlock()
	if a.ymusic.core == nil && !a.ymusic.running {
		release, ok := acquireFKCInstance()
		if !ok {
			return nil, errStandaloneFKC
		}
		release()
	}
	return a.ymusic.ensureCore(a.ymusicShow), nil
}

// SetYandexMusicEnabled включает или выключает модуль. При включении сразу ставит
// патч, если его нет или он устарел: одна кнопка — и музыка без цензуры.
func (a *App) SetYandexMusicEnabled(on bool) (YandexMusicView, error) {
	if !ymusicAvailable() {
		return a.GetYandexMusic(), errors.New("яндекс музыка для этой системы не выпускается")
	}
	if err := writeYMusicSettings(ymusicSettings{Enabled: on}); err != nil {
		return a.GetYandexMusic(), err
	}
	a.ymusic.mu.Lock()
	a.ymusic.err = ""
	var err error
	if on {
		if err = a.ymusic.start(a.ymusicShow); err == nil {
			core := a.ymusic.core
			if fkcapp.PatchProblem(core.PatchState()) {
				core.InstallPatch()
			} else if !core.Settings().Enabled {
				core.Toggle() // была пауза — включаем
			}
		} else {
			a.ymusic.err = err.Error()
		}
	} else {
		a.ymusic.stop()
	}
	a.ymusic.mu.Unlock()
	return a.GetYandexMusic(), err
}

// YandexMusicAction — кнопки вкладки: патч, пауза, перезапуск клиента, списки, история.
func (a *App) YandexMusicAction(action string) error {
	if action == "closeStandalone" {
		return a.closeStandaloneFKC()
	}
	core, err := a.coreForAction()
	if err != nil {
		return err
	}
	switch action {
	case "toggle":
		core.Toggle()
	case "install":
		core.InstallPatch()
	case "remove":
		core.RemovePatch()
	case "restartYM":
		core.RestartYM()
	case "reloadList":
		return core.ReloadList()
	case "clearHistory":
		core.ClearHistory()
	case "dismissError":
		core.DismissError()
		a.ymusic.mu.Lock()
		if a.ymusic.err != errStandaloneFKC.Error() {
			a.ymusic.err = ""
		}
		a.ymusic.mu.Unlock()
	case "findYM":
		return core.SetYMDir("")
	case "thanksSeen":
		core.ThanksSeen()
	case "thanksHide":
		core.ThanksHide()
	default:
		return fmt.Errorf("неизвестное действие %q", action)
	}
	return nil
}

// YandexMusicSetting меняет настройку ядра: restartYM (перезапуск клиента после
// патча) или metrics (анонимная статистика F_ckCensor).
func (a *App) YandexMusicSetting(key string, value bool) error {
	core, err := a.coreForAction()
	if err != nil {
		return err
	}
	return core.SetSetting(key, value)
}

// YandexMusicOpenReport открывает в Яндекс Музыке трек или альбом из карточки «спасибо».
func (a *App) YandexMusicOpenReport(kind, id string) error {
	core, err := a.coreForAction()
	if err != nil {
		return err
	}
	return core.OpenReport(kind, id)
}

// YandexMusicSelectFolder — выбрать папку Яндекс Музыки вручную. Пустая строка — отмена.
func (a *App) YandexMusicSelectFolder() (string, error) {
	if a.ctx == nil {
		return "", errors.New("окно ещё не готово")
	}
	title := "Папка Яндекс Музыки (где лежит «Яндекс Музыка.exe»)"
	if runtime.GOOS == "darwin" {
		title = "Приложение «Яндекс Музыка»"
	}
	core, err := a.coreForAction()
	if err != nil {
		return "", err
	}
	dir, err := wr.OpenDirectoryDialog(a.ctx, wr.OpenDialogOptions{Title: title})
	if err != nil || dir == "" {
		return "", err
	}
	return dir, core.SetYMDir(dir)
}

// closeStandaloneFKC закрывает отдельную программу F_ckCensor, убирает её из
// автозапуска и включает модуль в Evasion: работу берёт на себя Evasion.
func (a *App) closeStandaloneFKC() error {
	if err := killStandaloneFKC(); err != nil {
		return fmt.Errorf("не удалось закрыть другую программу подмены треков: %w — закройте её через значок в трее", err)
	}
	_ = winutil.SetAutostart(false)
	if _, err := a.SetYandexMusicEnabled(true); err != nil {
		return err
	}
	return nil
}
