//go:build darwin

package winutil

import (
	"os"
	"os/exec"
	"path/filepath"
)

// removeAutostart убирает LaunchAgent отдельной программы F_ckCensor.
func removeAutostart() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	for _, name := range []string{"ru.s4yn3x.fckcensor.plist"} {
		p := filepath.Join(home, "Library", "LaunchAgents", name)
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func openLink(url string) error { return exec.Command("open", url).Start() }
