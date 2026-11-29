package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/fitting-1c/evasion-ui/internal/fkc/ym"
)

// PulseSync-mod ставит в клиент свой app.asar и сверяет его контрольную сумму. Патч F_ckCensor
// меняет тот же файл, поэтому PulseSync пишет «мод не установлен», а его кнопка «Установить»
// возвращает asar без патча. Подделывать их проверку не будем — предупреждаем пользователя.

// pulseSyncMod — клиент в папке dir пропатчен PulseSync-mod: мод кладёт рядом с asar свой файл.
func pulseSyncMod(dir string) bool {
	if dir == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(ym.ASARPath(dir)+".unpacked", ".pulsesync_unpacked_checksum"))
	return err == nil
}

// pulseSyncAddon — в PulseSync установлен аддон FckCensor (исходный проект, Hazzz895):
// он тоже перехватывает звук треков и мешает патчу. Включён ли он, не узнать — настройки
// PulseSync зашифрованы, поэтому говорим только, что он установлен.
func pulseSyncAddon() bool {
	cfg, err := os.UserConfigDir()
	if err != nil {
		return false
	}
	metas, _ := filepath.Glob(filepath.Join(cfg, "PulseSync", "addons", "*", "metadata.json"))
	for _, m := range metas {
		b, err := os.ReadFile(m)
		if err != nil {
			continue
		}
		var meta struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(b, &meta) == nil && strings.EqualFold(strings.TrimSpace(meta.Name), "FckCensor") {
			return true
		}
	}
	return false
}
