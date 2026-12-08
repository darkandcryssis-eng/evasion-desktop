//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Clients built on Telegram Desktop: each takes a tg:// link after "--".
var telegramDesktopNames = []string{"Telegram.exe", "AyuGram.exe", "Kotatogram.exe", "64Gram.exe"}

// openTelegramLink opens a tg:// link. A portable Telegram, or one copied
// without its installer, leaves tg:// unregistered, and Windows then offers
// the Store instead: start the Telegram that is running or installed with the
// link, which hands it to the open window.
func openTelegramLink(link string, open func()) bool {
	if tgProtocolRegistered() {
		open()
		return true
	}
	exe := telegramDesktopExe()
	return exe != "" && startAsDesktopUser(exe, "--", link) == nil
}

func tgProtocolRegistered() bool {
	if exe := assocExecutable("tg"); exe != "" && !strings.EqualFold(filepath.Base(exe), "OpenWith.exe") {
		if _, err := os.Stat(exe); !os.IsNotExist(err) {
			return true
		}
	}
	// The Store version registers tg:// through its package, with no exe path.
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\Shell\Associations\UrlAssociations\tg\UserChoice`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	prog, _, err := k.GetStringValue("ProgId")
	return err == nil && strings.HasPrefix(strings.ToLower(prog), "appx")
}

var procAssocQueryString = windows.NewLazySystemDLL("shlwapi.dll").NewProc("AssocQueryStringW")

// assocExecutable returns the program Windows opens a protocol with, or "".
func assocExecutable(protocol string) string {
	const assocfInitIgnoreUnknown, assocstrExecutable = 0x400, 2
	assoc, err := windows.UTF16PtrFromString(protocol)
	if err != nil {
		return ""
	}
	verb, _ := windows.UTF16PtrFromString("open")
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	hr, _, _ := procAssocQueryString.Call(assocfInitIgnoreUnknown, assocstrExecutable, uintptr(unsafe.Pointer(assoc)), uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)))
	if hr != 0 {
		return ""
	}
	return windows.UTF16ToString(buf)
}

func telegramDesktopExe() string {
	if exe := runningTelegramOfThisUser(); exe != "" {
		return exe
	}
	for _, base := range []string{os.Getenv("APPDATA"), filepath.Join(os.Getenv("LOCALAPPDATA"), "Programs"), os.Getenv("ProgramFiles")} {
		if base == "" || base == "Programs" {
			continue
		}
		exe := filepath.Join(base, "Telegram Desktop", "Telegram.exe")
		if _, err := os.Stat(exe); err == nil {
			return exe
		}
	}
	return ""
}

func isTelegramDesktop(path string) bool {
	name := filepath.Base(path)
	for _, want := range telegramDesktopNames {
		if strings.EqualFold(name, want) {
			return true
		}
	}
	return false
}

// runningTelegramOfThisUser returns the path of a Telegram Desktop that runs
// under this Windows account: another account's program must not be started.
func runningTelegramOfThisUser() string {
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return ""
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(snap)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	for err = windows.Process32First(snap, &entry); err == nil; err = windows.Process32Next(snap, &entry) {
		if !isTelegramDesktop(windows.UTF16ToString(entry.ExeFile[:])) {
			continue
		}
		if path := processPathOfUser(entry.ProcessID, me.User.Sid); path != "" && !strings.Contains(strings.ToLower(path), `\windowsapps\`) {
			return path
		}
	}
	return ""
}

func processPathOfUser(pid uint32, sid *windows.SID) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var token windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &token) != nil {
		return ""
	}
	user, err := token.GetTokenUser()
	token.Close()
	if err != nil || !user.User.Sid.Equals(sid) {
		return ""
	}
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &size) != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}
