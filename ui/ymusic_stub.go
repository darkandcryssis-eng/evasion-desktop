//go:build !ymusic

package main

import "errors"

// Yandex Music patcher (F_ckCensor / ASAR patching) is intentionally excluded
// from the default privileged Evasion.exe binary (P2.13) to eliminate AV false
// positives (Kaspersky/Dr.Web) and separate non-privileged client patching from
// the elevated WinDivert network bypass. Use the standalone non-privileged
// helper (`ui/cmd/evasion-ymusic`) or build with `-tags ymusic` if needed.

type ymusicModule struct{}

// YandexMusicView preserves the Wails frontend contract when the embedded
// Yandex Music patcher is excluded from the privileged binary.
type YandexMusicView struct {
	Available  bool   `json:"available"`
	Enabled    bool   `json:"enabled"`
	Running    bool   `json:"running"`
	Standalone bool   `json:"standalone"`
	Error      string `json:"error"`
	State      any    `json:"state"`
	Repo       string `json:"repo"`
	YMDir      string `json:"ymDir"`
}

var errYMusicExtracted = errors.New("модуль Яндекс Музыки вынесен из основного привилегированного Evasion.exe в отдельную утилиту evasion-ymusic")

func (a *App) restoreYandexMusic() {}
func (a *App) stopYandexMusic()    {}

func (a *App) GetYandexMusic() YandexMusicView {
	return YandexMusicView{Available: false}
}

func (a *App) SetYandexMusicEnabled(bool) (YandexMusicView, error) {
	return YandexMusicView{Available: false}, errYMusicExtracted
}

func (a *App) YandexMusicAction(string) error {
	return errYMusicExtracted
}

func (a *App) YandexMusicSetting(string, bool) error {
	return errYMusicExtracted
}

func (a *App) YandexMusicOpenReport(string, string) error {
	return errYMusicExtracted
}

func (a *App) YandexMusicSelectFolder() (string, error) {
	return "", errYMusicExtracted
}
