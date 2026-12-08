//go:build !windows

package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"
)

// dialDiscordIPC ищет unix-сокет discord-ipc-N в каталогах, где его создаёт
// клиент Discord на macOS и Linux.
func dialDiscordIPC() (discordIPCConn, error) {
	var dirs []string
	for _, env := range []string{"XDG_RUNTIME_DIR", "TMPDIR", "TMP", "TEMP"} {
		if v := os.Getenv(env); v != "" {
			dirs = append(dirs, v)
		}
	}
	dirs = append(dirs, "/tmp")
	for _, dir := range dirs {
		for i := 0; i < 10; i++ {
			c, err := net.DialTimeout("unix", filepath.Join(dir, fmt.Sprintf("discord-ipc-%d", i)), time.Second)
			if err == nil {
				return c.(*net.UnixConn), nil
			}
		}
	}
	return nil, errDiscordIPCUnavailable
}
