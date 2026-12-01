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
	route, err := discordLaunchRoute(ctx, evasionProxy)
	if err != nil {
		return netcheck.ProxyRoute{}, err
	}
	if route.Kind != "" {
		return route, nil
	}
	return netcheck.WindowsSystemProxy(ctx, target)
}

func discordLaunchRoute(ctx context.Context, evasionProxy string) (netcheck.ProxyRoute, error) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return netcheck.ProxyRoute{}, err
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	var route netcheck.ProxyRoute
	found := false
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		if err := ctx.Err(); err != nil {
			return netcheck.ProxyRoute{}, err
		}
		if !strings.EqualFold(windows.UTF16ToString(entry.ExeFile[:]), "Discord.exe") {
			continue
		}
		args, err := discordProcessArgs(entry.ProcessID)
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			continue // process exited while enumerating
		}
		if err != nil {
			return netcheck.ProxyRoute{}, err
		}
		candidate, main, err := discordProxyFromArgs(args, evasionProxy)
		if err != nil {
			return netcheck.ProxyRoute{}, err
		}
		if !main {
			continue
		}
		if found && route != candidate {
			return netcheck.ProxyRoute{}, errDiscordRoute
		}
		route, found = candidate, true
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return netcheck.ProxyRoute{}, err
	}
	if !found {
		return netcheck.ProxyRoute{}, netcheck.ErrDiscordNotRunning
	}
	return route, nil
}

func discordProxyFromArgs(args []string, evasionProxy string) (netcheck.ProxyRoute, bool, error) {
	if len(args) == 0 {
		return netcheck.ProxyRoute{}, false, errDiscordRoute
	}
	for _, arg := range args[1:] {
		if strings.HasPrefix(arg, "--type=") {
			return netcheck.ProxyRoute{}, false, nil
		}
	}
	for _, arg := range args[1:] {
		if arg == "--" {
			break
		}
		name, _, _ := strings.Cut(arg, "=")
		switch strings.ToLower(name) {
		case "--no-proxy-server", "-no-proxy-server", "/no-proxy-server":
			return netcheck.ProxyRoute{Kind: netcheck.RouteDirect}, true, nil
		}
	}
	var route netcheck.ProxyRoute
	for _, arg := range args[1:] {
		if value, ok := strings.CutPrefix(arg, "--proxy-server="); ok {
			host, _, err := net.SplitHostPort(evasionProxy)
			if err != nil || !net.ParseIP(host).IsLoopback() || value != "http://"+evasionProxy {
				return netcheck.ProxyRoute{}, true, errDiscordRoute
			}
			route = netcheck.ProxyRoute{Kind: netcheck.RouteEvasionProxy, Address: evasionProxy}
		}
	}
	return route, true, nil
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
