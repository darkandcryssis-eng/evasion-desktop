//go:build windows

package winutil

import (
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const runKey = `Software\Microsoft\Windows\CurrentVersion\Run`

// Имена записей автозапуска отдельной программы F_ckCensor (новое и старое).
var standaloneIDs = []string{"F_ckCensor", "FkCensor"}

func removeAutostart() error {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	for _, id := range standaloneIDs {
		if err := k.DeleteValue(id); err != nil && err != registry.ErrNotExist {
			return err
		}
	}
	return nil
}

func openLink(url string) error {
	cmd := exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	return cmd.Start()
}
