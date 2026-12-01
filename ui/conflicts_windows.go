//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const servicesKey = `SYSTEM\CurrentControlSet\Services`

// clearConflicts останавливает сторонние средства обхода и убирает битую
// запись драйвера WinDivert. Службы идут первыми: иначе диспетчер служб
// поднимет убитый процесс заново.
func clearConflicts() conflictReport {
	var r conflictReport
	stopConflictServices(&r)
	killConflictProcesses(&r)
	dropStaleDriver(&r)
	return r
}

func serviceImagePath(name string) string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, servicesKey+`\`+name, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	path, _, _ := k.GetStringValue("ImagePath")
	return path
}

func stopConflictServices(r *conflictReport) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, servicesKey, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return
	}
	names, _ := key.ReadSubKeyNames(-1)
	key.Close()
	var m *mgr.Mgr
	for _, name := range names {
		if driverServiceName.MatchString(name) || !isConflictService(serviceImagePath(name)) {
			continue
		}
		if m == nil {
			if m, err = mgr.Connect(); err != nil {
				return
			}
			defer m.Disconnect()
		}
		s, err := m.OpenService(name)
		if err != nil {
			continue
		}
		st, err := s.Query()
		if err == nil && st.State != svc.Stopped {
			if stopService(s) {
				r.Stopped = append(r.Stopped, "служба "+name)
			} else {
				r.Failed = append(r.Failed, "служба "+name)
			}
		}
		s.Close()
	}
}

func stopService(s *mgr.Service) bool {
	_, _ = s.Control(svc.Stop)
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if st, err := s.Query(); err != nil || st.State == svc.Stopped {
			return err == nil
		}
	}
	return false
}

func killConflictProcesses(r *conflictReport) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return
	}
	defer windows.CloseHandle(snapshot)
	stopped, failed := map[string]bool{}, map[string]bool{}
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		name := windows.UTF16ToString(entry.ExeFile[:])
		if !isConflictProcess(name) || entry.ProcessID == uint32(os.Getpid()) {
			continue
		}
		name = strings.ToLower(name)
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, entry.ProcessID)
		if err != nil {
			if !failed[name] {
				r.Failed = append(r.Failed, name)
				failed[name] = true
			}
			continue
		}
		image, imageErr := processHandleImage(h)
		if imageErr == nil && !strings.EqualFold(filepath.Base(image), name) {
			windows.CloseHandle(h)
			continue
		}
		// Ждём выхода: дескриптор WinDivert освобождается только с процессом.
		var exited bool
		if imageErr == nil && windows.TerminateProcess(h, 0) == nil {
			result, err := windows.WaitForSingleObject(h, 2000)
			exited = err == nil && result == windows.WAIT_OBJECT_0
		}
		if exited {
			if !stopped[name] {
				r.Stopped = append(r.Stopped, name)
				stopped[name] = true
			}
		} else if !failed[name] {
			r.Failed = append(r.Failed, name)
			failed[name] = true
		}
		windows.CloseHandle(h)
	}
}

func dropStaleDriver(r *conflictReport) {
	const name = "WinDivert"
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, servicesKey+`\`+name, registry.QUERY_VALUE)
	if err != nil {
		return
	}
	path, _, _ := k.GetStringValue("ImagePath")
	start, _, startErr := k.GetIntegerValue("Start")
	k.Close()
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }
	if !staleDriver(path, startErr == nil && start == 4, os.Getenv("SystemRoot"), exists) {
		return
	}
	m, err := mgr.Connect()
	if err != nil {
		return
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return
	}
	defer s.Close()
	if st, err := s.Query(); err != nil || st.State != svc.Stopped {
		return
	}
	if s.Delete() == nil {
		r.Stopped = append(r.Stopped, "устаревшая запись драйвера WinDivert")
	}
}
