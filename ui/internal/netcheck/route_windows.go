//go:build windows

package netcheck

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	warpProxy                  = "127.0.0.1:17657"
	winHTTPAutoDetectionFailed = windows.Errno(12180)
)

var (
	winHTTP            = windows.NewLazySystemDLL("winhttp.dll")
	winHTTPOpen        = winHTTP.NewProc("WinHttpOpen")
	winHTTPSetTimeouts = winHTTP.NewProc("WinHttpSetTimeouts")
	winHTTPGetProxy    = winHTTP.NewProc("WinHttpGetProxyForUrl")
	winHTTPGetIEConfig = winHTTP.NewProc("WinHttpGetIEProxyConfigForCurrentUser")
	winHTTPClose       = winHTTP.NewProc("WinHttpCloseHandle")
	globalFree         = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalFree")
	errUnknownRoute    = errors.New("browser route unavailable")
)

func browserRoute(ctx context.Context, target string) (string, error) {
	key, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if err != nil {
		return "", err
	}
	defer key.Close()
	pacURL, _, err := key.GetStringValue("AutoConfigURL")
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return "", err
	}
	enabled, _, err := key.GetIntegerValue("ProxyEnable")
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return "", err
	}
	if enabled != 0 {
		manual, _, err := key.GetStringValue("ProxyServer")
		if err != nil && !errors.Is(err, registry.ErrNotExist) {
			return "", err
		}
		if manual != "" {
			return "", errForeignProxy
		}
	}
	if pacURL == "" {
		autoDetect, err := currentUserAutoDetect()
		if err != nil {
			return "", err
		}
		return defaultBrowserRoute(ctx, target, autoDetect, resolvePAC)
	}
	pac, err := url.Parse(pacURL)
	if err != nil || pac.Scheme != "http" || pac.User != nil || pac.Path != "/proxy.pac" ||
		(pac.Host != warpProxy && pac.Host != "127.0.0.1:17658") {
		return "", errForeignProxy
	}
	return resolvePAC(ctx, pacURL, target)
}

func currentUserAutoDetect() (bool, error) {
	config, err := currentUserProxyConfig()
	return config.autoDetect, err
}

type windowsProxyConfig struct {
	autoDetect          bool
	pac, manual, bypass string
}

func currentUserProxyConfig() (windowsProxyConfig, error) {
	var config struct {
		autoDetect            uint32
		pacURL, proxy, bypass *uint16
	}
	ok, _, err := winHTTPGetIEConfig.Call(uintptr(unsafe.Pointer(&config)))
	for _, value := range []*uint16{config.pacURL, config.proxy, config.bypass} {
		if value != nil {
			defer globalFree.Call(uintptr(unsafe.Pointer(value)))
		}
	}
	if ok == 0 {
		return windowsProxyConfig{}, err
	}
	return windowsProxyConfig{config.autoDetect != 0, windows.UTF16PtrToString(config.pacURL), windows.UTF16PtrToString(config.proxy), windows.UTF16PtrToString(config.bypass)}, nil
}

func defaultBrowserRoute(ctx context.Context, target string, autoDetect bool, resolve func(context.Context, string, string) (string, error)) (string, error) {
	if !autoDetect {
		return "", nil
	}
	proxy, err := resolve(ctx, "", target)
	if errors.Is(err, winHTTPAutoDetectionFailed) {
		return "", nil
	}
	return proxy, err
}

func resolvePAC(ctx context.Context, pacURL, target string) (string, error) {
	return resolveWindowsPAC(ctx, pacURL, target, winHTTPProxyForURL)
}

func resolveWindowsPAC(ctx context.Context, pacURL, target string, resolve func(string, string) (string, error)) (string, error) {
	type result struct {
		proxy string
		err   error
	}
	ready := make(chan result, 1)
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	go func() {
		proxy, err := resolve(pacURL, target)
		ready <- result{proxy, err}
	}()
	select {
	case res := <-ready:
		return res.proxy, res.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func winHTTPProxyForURL(pacURL, target string) (string, error) {
	raw, err := winHTTPRawProxyForURL(pacURL, target)
	if err != nil || raw == "" {
		return raw, err
	}
	first, _, _ := strings.Cut(raw, ";")
	if strings.TrimSpace(first) == warpProxy {
		return warpProxy, nil
	}
	return "", errUnknownRoute
}

func winHTTPRawProxyForURL(pacURL, target string) (string, error) {
	u, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return "", err
	}
	const (
		noProxy      = 1
		namedProxy   = 3
		autoDetect   = 1
		configPACURL = 2
		detectDHCP   = 1
		detectDNS    = 2
	)
	session, _, err := winHTTPOpen.Call(0, noProxy, 0, 0, 0)
	if session == 0 {
		return "", err
	}
	defer winHTTPClose.Call(session)
	if ok, _, err := winHTTPSetTimeouts.Call(session, 2500, 2500, 2500, 2500); ok == 0 {
		return "", err
	}
	options := struct {
		flags, autoDetectFlags uint32
		configURL              *uint16
		reserved               uintptr
		reservedFlags, logon   uint32
	}{flags: autoDetect, autoDetectFlags: detectDHCP | detectDNS}
	if pacURL != "" {
		pac, err := windows.UTF16PtrFromString(pacURL)
		if err != nil {
			return "", err
		}
		options.flags, options.autoDetectFlags, options.configURL = configPACURL, 0, pac
	}
	var info struct {
		accessType uint32
		proxy      *uint16
		bypass     *uint16
	}
	ok, _, err := winHTTPGetProxy.Call(session, uintptr(unsafe.Pointer(u)), uintptr(unsafe.Pointer(&options)), uintptr(unsafe.Pointer(&info)))
	if info.proxy != nil {
		defer globalFree.Call(uintptr(unsafe.Pointer(info.proxy)))
	}
	if info.bypass != nil {
		defer globalFree.Call(uintptr(unsafe.Pointer(info.bypass)))
	}
	if ok == 0 {
		return "", err
	}
	if info.accessType == noProxy {
		return "", nil
	}
	if info.accessType == namedProxy && info.proxy != nil {
		return windows.UTF16PtrToString(info.proxy), nil
	}
	return "", errUnknownRoute
}
