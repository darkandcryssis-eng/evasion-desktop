//go:build windows

package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// runningProcessNames — имена исполняемых файлов всех процессов (Toolhelp).
func runningProcessNames() ([]string, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err = windows.Process32First(snap, &entry); err != nil {
		return nil, err
	}
	var names []string
	for {
		names = append(names, windows.UTF16ToString(entry.ExeFile[:]))
		if err = windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	return names, nil
}

// runningProcessPaths — полные пути исполняемых файлов запущенных процессов.
// Процессы, путь которых прочитать нельзя (системные, защищённые), пропущены.
func runningProcessPaths() ([]string, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err = windows.Process32First(snap, &entry); err != nil {
		return nil, err
	}
	var paths []string
	for {
		if h, e := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, entry.ProcessID); e == nil {
			buf := make([]uint16, 1024)
			size := uint32(len(buf))
			if windows.QueryFullProcessImageName(h, 0, &buf[0], &size) == nil {
				paths = append(paths, windows.UTF16ToString(buf[:size]))
			}
			windows.CloseHandle(h)
		}
		if err = windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	return paths, nil
}
