//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fitting-1c/evasion-ui/internal/netcheck"
	"golang.org/x/sys/windows"
)

func TestDiscordProcessArgs(t *testing.T) {
	args, err := discordProcessArgs(windows.GetCurrentProcessId())
	if err != nil || len(args) == 0 || !strings.EqualFold(filepath.Base(args[0]), filepath.Base(os.Args[0])) {
		t.Fatalf("reading current process command line: %v", err)
	}
}

func TestDiscordProxyFromArgs(t *testing.T) {
	const proxy = "127.0.0.1:17657"
	direct := netcheck.ProxyRoute{Kind: netcheck.RouteDirect}
	for _, tc := range []struct {
		name       string
		want       netcheck.ProxyRoute
		args       []string
		main, fail bool
	}{
		{name: "use system settings", args: []string{"Discord.exe", "--disable-features=DnsOverHttps"}, main: true},
		{name: "proxy", args: []string{"Discord.exe", "--proxy-server=http://" + proxy}, want: netcheck.ProxyRoute{Kind: netcheck.RouteEvasionProxy, Address: proxy}, main: true},
		{name: "child", args: []string{"Discord.exe", "--proxy-server=http://" + proxy, "--type=renderer"}},
		{name: "other proxy", args: []string{"Discord.exe", "--proxy-server=http://example.com"}, main: true, fail: true},
		{name: "direct", args: []string{"Discord.exe", "--no-proxy-server"}, want: direct, main: true},
		{name: "direct with equals", args: []string{"Discord.exe", "--no-proxy-server="}, want: direct, main: true},
		{name: "direct Windows switch spelling", args: []string{"Discord.exe", "/NO-PROXY-SERVER"}, want: direct, main: true},
		{name: "direct before proxy", args: []string{"Discord.exe", "--no-proxy-server", "--proxy-server=http://" + proxy}, want: direct, main: true},
		{name: "direct after unsupported proxy", args: []string{"Discord.exe", "--proxy-server=http://example.com", "--no-proxy-server=false"}, want: direct, main: true},
		{name: "child with no proxy", args: []string{"Discord.exe", "--no-proxy-server", "--type=renderer"}},
		{name: "no proxy after switch terminator", args: []string{"Discord.exe", "--", "--no-proxy-server"}, main: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, main, err := discordProxyFromArgs(tc.args, proxy)
			if got != tc.want || main != tc.main || (err != nil) != tc.fail {
				t.Fatalf("route=%+v, main=%v, err=%v", got, main, err)
			}
		})
	}
}
