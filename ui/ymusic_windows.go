//go:build windows && ymusic

package main

import (
	"errors"
	"time"

	"golang.org/x/sys/windows"
)

// fkcMutex — мьютекс «единственной копии» F_ckCensor. Пока модуль включён, его держит
// Evasion: отдельная программа F_ckCensor при запуске увидит его и вместо второй
// копии попросит показать окно — Evasion откроет вкладку «Музыка».
const fkcMutex = `Global\FkCensor_SingleInstance`

func acquireFKCInstance() (release func(), ok bool) {
	name, _ := windows.UTF16PtrFromString(fkcMutex)
	h, err := windows.CreateMutex(nil, false, name)
	if err != nil {
		if h != 0 {
			windows.CloseHandle(h)
		}
		return nil, false
	}
	return func() { windows.CloseHandle(h) }, true
}

var standaloneFKCImages = []string{"F_ckCensor.exe", "FkCensor.exe"}

func killStandaloneFKC() error {
	for _, image := range standaloneFKCImages {
		_ = runHidden("taskkill", "/F", "/IM", image, "/T")
	}
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		alive := false
		for _, image := range standaloneFKCImages {
			alive = alive || processRunning(image)
		}
		if !alive {
			// мьютекс освобождается вместе с процессом
			if release, ok := acquireFKCInstance(); ok {
				release()
				return nil
			}
		}
	}
	return errors.New("процесс не завершился")
}
