//go:build windows

package main

import (
	"errors"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

func duplicateWindowsMusicShellToken(shellToken windows.Token) (windows.Token, error) {
	var token windows.Token
	err := windows.DuplicateTokenEx(shellToken, windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE|windows.TOKEN_ASSIGN_PRIMARY, nil,
		windows.SecurityImpersonation, windows.TokenPrimary, &token)
	return token, err
}

func startWindowsMusicBrowser(exe, url string) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return startBrowserMusicCommand(exe, url)
	}
	shell := windows.GetShellWindow()
	if shell == 0 {
		return errors.New("не удалось найти пользовательский Проводник")
	}
	var pid uint32
	if _, err := windows.GetWindowThreadProcessId(shell, &pid); err != nil {
		return err
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(process)
	var queryToken windows.Token
	if err := windows.OpenProcessToken(process, windows.TOKEN_QUERY, &queryToken); err != nil {
		return err
	}
	defer queryToken.Close()
	return launchWindowsMusicBrowserForShell(queryToken.IsElevated(), func() error {
		return startBrowserMusicCommand(exe, url)
	}, func() error {
		var shellToken windows.Token
		if err := windows.OpenProcessToken(process, windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &shellToken); err != nil {
			return err
		}
		defer shellToken.Close()
		return startWindowsMusicBrowserWithShellToken(exe, url, shellToken)
	})
}

func launchWindowsMusicBrowserForShell(shellElevated bool, launchDirect, launchWithToken func() error) error {
	if shellElevated {
		return launchDirect()
	}
	return launchWithToken()
}

func startWindowsMusicBrowserWithShellToken(exe, url string, shellToken windows.Token) error {
	token, err := duplicateWindowsMusicShellToken(shellToken)
	if err != nil {
		return err
	}
	defer token.Close()
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, token, false); err != nil {
		return err
	}
	defer windows.DestroyEnvironmentBlock(env)
	app, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	args, err := windows.UTF16PtrFromString(windows.ComposeCommandLine([]string{exe, url}))
	if err != nil {
		return err
	}
	dir, err := windows.UTF16PtrFromString(filepath.Dir(exe))
	if err != nil {
		return err
	}
	startup := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{}))}
	var child windows.ProcessInformation
	create := windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateProcessWithTokenW")
	ok, _, callErr := create.Call(uintptr(token), 0, uintptr(unsafe.Pointer(app)), uintptr(unsafe.Pointer(args)),
		windows.CREATE_UNICODE_ENVIRONMENT, uintptr(unsafe.Pointer(env)), uintptr(unsafe.Pointer(dir)),
		uintptr(unsafe.Pointer(&startup)), uintptr(unsafe.Pointer(&child)))
	if ok == 0 {
		return callErr
	}
	_ = windows.CloseHandle(child.Thread)
	return windows.CloseHandle(child.Process)
}
