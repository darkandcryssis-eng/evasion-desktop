//go:build windows

package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// Имена и доступные пути из одного снимка. nil — все пути для ручного выбора.
func runningProcesses(match func(string) bool) ([]string, []string, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, nil, err
	}
	defer windows.CloseHandle(snap)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err = windows.Process32First(snap, &entry); err != nil {
		return nil, nil, err
	}
	var names, paths []string
	for ; err == nil; err = windows.Process32Next(snap, &entry) {
		if match != nil {
			name := windows.UTF16ToString(entry.ExeFile[:])
			if !match(name) {
				continue
			}
			names = append(names, name)
		}
		if h, e := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, entry.ProcessID); e == nil {
			buf := make([]uint16, 1024)
			size := uint32(len(buf))
			if windows.QueryFullProcessImageName(h, 0, &buf[0], &size) == nil {
				paths = append(paths, windows.UTF16ToString(buf[:size]))
			}
			windows.CloseHandle(h)
		}
	}
	return names, paths, nil
}
