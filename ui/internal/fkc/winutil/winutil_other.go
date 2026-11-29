//go:build !windows && !darwin

package winutil

import "os/exec"

func removeAutostart() error { return nil }

func openLink(url string) error { return exec.Command("xdg-open", url).Start() }
