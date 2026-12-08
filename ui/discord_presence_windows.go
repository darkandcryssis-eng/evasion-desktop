//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

// discordPipe — клиентский конец канала \\.\pipe\discord-ipc-N. Канал открыт
// с FILE_FLAG_OVERLAPPED: каждая операция ждёт не дольше дедлайна и
// отменяется через CancelIoEx, поэтому зависший Discord не блокирует выход.
// SECURITY_IDENTIFICATION: сервер канала (чужой процесс под этим именем) не
// может выполнять действия от имени Evasion, запущенного с правами
// администратора.
type discordPipe struct {
	mu       sync.Mutex
	h        windows.Handle
	deadline time.Time
}

func dialDiscordIPC() (discordIPCConn, error) {
	var last error = errDiscordIPCUnavailable
	for i := 0; i < 10; i++ {
		name, err := windows.UTF16PtrFromString(fmt.Sprintf(`\\.\pipe\discord-ipc-%d`, i))
		if err != nil {
			return nil, err
		}
		h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if err == nil {
			return &discordPipe{h: h}, nil
		}
		if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			last = err
		}
	}
	return nil, last
}

func (p *discordPipe) SetDeadline(t time.Time) error {
	p.mu.Lock()
	p.deadline = t
	p.mu.Unlock()
	return nil
}

func (p *discordPipe) io(buf []byte, write bool) (int, error) {
	p.mu.Lock()
	h, deadline := p.h, p.deadline
	p.mu.Unlock()
	if h == windows.InvalidHandle {
		return 0, os.ErrClosed
	}
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)
	ov := &windows.Overlapped{HEvent: ev}
	var n uint32
	if write {
		err = windows.WriteFile(h, buf, &n, ov)
	} else {
		err = windows.ReadFile(h, buf, &n, ov)
	}
	if err != nil && !errors.Is(err, windows.ERROR_IO_PENDING) {
		return int(n), err
	}
	wait := uint32(windows.INFINITE)
	if !deadline.IsZero() {
		wait = uint32(max(time.Until(deadline).Milliseconds(), 0))
	}
	if ev, _ := windows.WaitForSingleObject(ev, wait); ev == uint32(windows.WAIT_TIMEOUT) {
		_ = windows.CancelIoEx(h, ov)
		_ = windows.GetOverlappedResult(h, ov, &n, true)
		return int(n), os.ErrDeadlineExceeded
	}
	if err := windows.GetOverlappedResult(h, ov, &n, false); err != nil {
		return int(n), err
	}
	return int(n), nil
}

func (p *discordPipe) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	return p.io(b, false)
}

func (p *discordPipe) Write(b []byte) (int, error) {
	total := 0
	for total < len(b) {
		n, err := p.io(b[total:], true)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func (p *discordPipe) Close() error {
	p.mu.Lock()
	h := p.h
	p.h = windows.InvalidHandle
	p.mu.Unlock()
	if h == windows.InvalidHandle {
		return nil
	}
	return windows.CloseHandle(h)
}
