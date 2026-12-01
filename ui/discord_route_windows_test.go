//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	for _, tc := range []struct {
		name, want string
		args       []string
		main, fail bool
	}{
		{name: "use system settings", args: []string{"Discord.exe", "--disable-features=DnsOverHttps"}, main: true},
		{name: "proxy", args: []string{"Discord.exe", "--proxy-server=http://" + proxy}, want: proxy, main: true},
		{name: "child", args: []string{"Discord.exe", "--proxy-server=http://" + proxy, "--type=renderer"}},
		{name: "other proxy", args: []string{"Discord.exe", "--proxy-server=http://example.com"}, main: true, fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, main, err := discordProxyFromArgs(tc.args, proxy)
			if got != tc.want || main != tc.main || (err != nil) != tc.fail {
				t.Fatalf("route=%q, main=%v, err=%v", got, main, err)
			}
		})
	}
}
