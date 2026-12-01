//go:build windows

package main

import (
	"context"
	"errors"
	"net"
	"strings"
	"unsafe"

	"github.com/fitting-1c/evasion-ui/internal/netcheck"
	"golang.org/x/sys/windows"
)

var errDiscordRoute = errors.New("Discord route could not be determined")

func discordClientRoute(ctx context.Context, evasionProxy, target string) (netcheck.ProxyRoute, error) {
	proxy, err := discordClientProxy(ctx, evasionProxy)
	if err != nil {
		return netcheck.ProxyRoute{}, err
	}
	if proxy != "" {
		return netcheck.ProxyRoute{Kind: netcheck.RouteEvasionProxy, Address: proxy}, nil
	}
	return netcheck.WindowsSystemProxy(ctx, target)
}

func discordClientProxy(ctx context.Context, evasionProxy string) (string, error) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	var proxy string
	found := false
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if !strings.EqualFold(windows.UTF16ToString(entry.ExeFile[:]), "Discord.exe") {
			continue
		}
		args, err := discordProcessArgs(entry.ProcessID)
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			continue // process exited while enumerating
		}
		if err != nil {
			return "", err
		}
		path, main, err := discordProxyFromArgs(args, evasionProxy)
		if err != nil {
			return "", err
		}
		if !main {
			continue
		}
		if found && proxy != path {
			return "", errDiscordRoute
		}
		proxy, found = path, true
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return "", err
	}
	if !found {
		return "", netcheck.ErrDiscordNotRunning
	}
	return proxy, nil
}

func discordProxyFromArgs(args []string, evasionProxy string) (string, bool, error) {
	if len(args) == 0 {
		return "", false, errDiscordRoute
	}
	for _, arg := range args[1:] {
		if strings.HasPrefix(arg, "--type=") {
			return "", false, nil
		}
	}
	var proxy string
	for _, arg := range args[1:] {
		if value, ok := strings.CutPrefix(arg, "--proxy-server="); ok {
			host, _, err := net.SplitHostPort(evasionProxy)
			if err != nil || !net.ParseIP(host).IsLoopback() || value != "http://"+evasionProxy {
				return "", true, errDiscordRoute
			}
			proxy = evasionProxy
		}
	}
	return proxy, true, nil
}

func discordProcessArgs(pid uint32) ([]string, error) {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(handle)
	var header windows.NTUnicodeString
	headerSize := int(unsafe.Sizeof(header))
	var size uint32
	err = windows.NtQueryInformationProcess(handle, windows.ProcessCommandLineInformation, nil, 0, &size)
	if err != windows.STATUS_INFO_LENGTH_MISMATCH && err != windows.STATUS_BUFFER_TOO_SMALL {
		return nil, errDiscordRoute
	}
	if size < uint32(headerSize) || size > uint32(headerSize)+(1<<16) {
		return nil, errDiscordRoute
	}
	buf := make([]byte, size)
	base := unsafe.Pointer(&buf[0])
	if err := windows.NtQueryInformationProcess(handle, windows.ProcessCommandLineInformation, base, size, &size); err != nil {
		return nil, err
	}
	if size < uint32(headerSize) || size > uint32(len(buf)) {
		return nil, errDiscordRoute
	}
	buf = buf[:size]
	value := (*windows.NTUnicodeString)(base)
	offset := uintptr(unsafe.Pointer(value.Buffer)) - uintptr(base)
	n := uintptr(value.Length)
	if offset < uintptr(headerSize) || offset%2 != 0 || offset > uintptr(len(buf)) || n == 0 || n%2 != 0 || n > uintptr(len(buf))-offset {
		return nil, errDiscordRoute
	}
	commandLine := windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&buf[offset])), n/2))
	return windows.DecomposeCommandLine(commandLine)
}
