//go:build !windows && ymusic

package main

import (
	"errors"
	"net"
	"os/exec"
	"time"
)

// fkcInstanceAddr — «единственная копия» F_ckCensor на macOS: занятый порт. Пока
// модуль включён, порт держит Evasion, и отдельная программа F_ckCensor не запустится
// второй копией.
const fkcInstanceAddr = "127.0.0.1:17843"

func acquireFKCInstance() (release func(), ok bool) {
	l, err := net.Listen("tcp", fkcInstanceAddr)
	if err != nil {
		return nil, false
	}
	return func() { _ = l.Close() }, true
}

func killStandaloneFKC() error {
	_ = exec.Command("pkill", "-x", "F_ckCensor").Run()
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if release, ok := acquireFKCInstance(); ok {
			release()
			return nil
		}
	}
	return errors.New("процесс не завершился")
}
