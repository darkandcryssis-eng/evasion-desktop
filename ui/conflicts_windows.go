//go:build windows

package main

import (
	"errors"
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

// clearConflicts останавливает сторонние средства обхода и убирает битые
// или зависшие службы драйвера WinDivert. Службы идут первыми: иначе диспетчер
// служб поднимет убитый процесс заново.
func clearConflicts(resetMainDriver bool, expectedSys string) conflictReport {
	var r conflictReport
	stopConflictServices(&r)
	killConflictProcesses(&r)
	resetDriverServices(&r, resetMainDriver, expectedSys)
	return r
}

func resetWinDivertDrivers(expectedSys string) {
	var r conflictReport
	resetDriverServices(&r, true, expectedSys)
}

func removeStaleWinDivertService() {
	m, err := mgr.Connect()
	if err != nil {
		return
	}
	defer m.Disconnect()
	const name = "WinDivert"
	s, err := m.OpenService(name)
	if err != nil {
		return
	}
	defer s.Close()
	path, disabled := driverRegistration(name)
	exists := func(p string) bool {
		_, err := os.Stat(p)
		return !errors.Is(err, os.ErrNotExist)
	}
	if st, err := s.Query(); err == nil && st.State == svc.Stopped && staleDriver(path, disabled, os.Getenv("SystemRoot"), exists) {
		_ = s.Delete()
	}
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

func driverRegistration(name string) (path string, disabled bool) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, servicesKey+`\`+name, registry.QUERY_VALUE)
	if err != nil {
		return "", false
	}
	defer k.Close()
	path, _, _ = k.GetStringValue("ImagePath")
	start, _, err := k.GetIntegerValue("Start")
	return path, err == nil && start == mgr.StartDisabled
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

func winDivertServiceNames() []string {
	seen := map[string]bool{}
	var names []string
	add := func(name string) {
		key := strings.ToLower(name)
		if !seen[key] {
			seen[key] = true
			names = append(names, name)
		}
	}
	add("WinDivert14")
	if key, err := registry.OpenKey(registry.LOCAL_MACHINE, servicesKey, registry.ENUMERATE_SUB_KEYS); err == nil {
		found, _ := key.ReadSubKeyNames(-1)
		key.Close()
		for _, name := range found {
			if driverServiceName.MatchString(name) && !strings.EqualFold(name, "WinDivert") {
				add(name)
			}
		}
	}
	add("WinDivert")
	return names
}

func resetDriverServices(r *conflictReport, allowMain bool, expectedSys string) {
	m, err := mgr.Connect()
	if err != nil {
		return
	}
	defer m.Disconnect()
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }
	systemRoot := os.Getenv("SystemRoot")
	for _, name := range winDivertServiceNames() {
		isMain := strings.EqualFold(name, "WinDivert")
		if isMain && !allowMain {
			continue
		}
		s, err := m.OpenService(name)
		if err != nil {
			continue
		}
		st, err := s.Query()
		stoppedRunning := false
		if err == nil && st.State != svc.Stopped {
			if stopService(s) {
				stoppedRunning = true
				st, err = s.Query()
			}
		}
		deleted := false
		if err == nil && st.State == svc.Stopped {
			path, disabled := driverRegistration(name)
			if shouldDeleteDriverService(name, path, expectedSys, disabled, systemRoot, exists) {
				if s.Delete() == nil {
					deleted = true
					r.Stopped = append(r.Stopped, "устаревшая запись драйвера "+name)
				}
			}
		}
		if stoppedRunning && !deleted {
			r.Stopped = append(r.Stopped, "служба драйвера "+name)
		}
		s.Close()
	}
}

// stopIdleWinDivert выгружает службу WinDivert при штатном выходе из Evasion,
// когда ни один движок больше не работает. Если другой процесс держит открытый
// дескриптор, Windows откажет в остановке, и это безопасно игнорируется.
func stopIdleWinDivert() {
	m, err := mgr.Connect()
	if err != nil {
		return
	}
	defer m.Disconnect()
	s, err := m.OpenService("WinDivert")
	if err != nil {
		return
	}
	defer s.Close()
	if st, err := s.Query(); err == nil && st.State != svc.Stopped {
		_ = stopService(s)
	}
}
