package main

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Образец в формате .bat flowseal: продолжения строк ^, переменные путей,
// профиль голоса Discord посередине.
const zapretSampleBat = "@echo off\r\n" +
	"set \"BIN=%~dp0bin\\\"\r\n" +
	"start \"zapret: %~n0\" /min \"%BIN%winws2.exe\" --wf-tcp-out=80,443,2053,%GameFilterTCP% --wf-udp-out=443,19294-19344,50000-50100,%GameFilterUDP% ^\r\n" +
	"\r\n" +
	"--lua-init=@\"%LUA%zapret-lib.lua\" ^\r\n" +
	"--new ^\r\n" +
	"\r\n" +
	"--name=\"Discord Voice\" ^\r\n" +
	"--filter-udp=19294-19344,50000-50100 ^\r\n" +
	"--lua-desync=fake:blob=ACTIVE_DISCORD:repeats=6 ^\r\n" +
	"--new ^\r\n" +
	"\r\n" +
	"--name=\"Youtube\" ^\r\n" +
	"--filter-tcp=443 ^\r\n" +
	"--hostlist=\"%LISTS%list-google.txt\" ^\r\n" +
	"--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google:ip_id=zero\r\n" +
	"echo done\r\n"

func TestParseZapretBat(t *testing.T) {
	dir := filepath.Join("C:", "Ev", "runtime", "zapret")
	args, err := parseZapretBat(zapretSampleBat, dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"--wf-tcp-out=80,443,2053",
		"--wf-udp-out=443",
		"--lua-init=@" + filepath.Join(dir, "lua") + string(filepath.Separator) + "zapret-lib.lua",
		"--new",
		"--name=Youtube",
		"--filter-tcp=443",
		"--hostlist=" + filepath.Join(dir, "lists") + string(filepath.Separator) + "list-google.txt",
		"--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google:ip_id=zero",
	}
	if !slices.Equal(args, want) {
		t.Fatalf("args:\n%s\nwant:\n%s", strings.Join(args, "\n"), strings.Join(want, "\n"))
	}
}

func TestZapretExtraDomainsAddsInstagramAndTelegram(t *testing.T) {
	got := zapretExtraDomains(map[string][]string{"instagram": {"Instagram.com", "fbcdn.net"}})
	for _, d := range []string{"instagram.com", "fbcdn.net", "web.telegram.org"} {
		if !slices.Contains(got, d) {
			t.Fatalf("%s missing from %v", d, got)
		}
	}
	if strings.Count(strings.Join(got, " "), "fbcdn.net") != 1 {
		t.Fatalf("duplicates in %v", got)
	}
}
