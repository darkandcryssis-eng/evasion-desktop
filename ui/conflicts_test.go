package main

import (
	"strings"
	"testing"
)

func TestConflictDetection(t *testing.T) {
	for _, name := range []string{"winws.exe", "WinWS.EXE", "goodbyedpi.exe", "ciadpi.exe", "winws2.exe"} {
		if !isConflictProcess(name) {
			t.Errorf("%s not recognised", name)
		}
	}
	for _, name := range []string{"evasion.exe", "Evasion.exe", "Discord.exe", "chrome.exe", "winws.exe.bak"} {
		if isConflictProcess(name) {
			t.Errorf("%s must not be stopped", name)
		}
	}
	services := []struct {
		name, image string
		want        bool
	}{
		{"zapret", "", false},
		{"GoodbyeDPI", `C:\Windows\system32\svchost.exe -k unrelated`, false},
		{"GoodbyeDPI", `"C:\gdpi\x86_64\goodbyedpi.exe" -9`, true},
		{"service_discord", `"C:\Program Files\bypass\bin\winws.exe" --wf-tcp=443`, true},
		{"custom", `C:\tools\winws.exe --wf-tcp=443 --dpi-desync=fake`, true},
		{"service_user", `C:\Users\alex.exeter\bypass\winws.exe --wf-tcp=443`, true},
		{"tabbed", "C:\\bypass\\winws.exe\t--wf-tcp=443", true},
		{"other", `C:\Users\alex.exeter\app\tool.exe winws.exe`, false},
		{"WinDivert", `\??\C:\bypass\bin\WinDivert64.sys`, false},
		{"BFE", `C:\Windows\system32\svchost.exe -k LocalServiceNoNetworkFirewall -p`, false},
		{"Dnscache", `C:\Windows\system32\svchost.exe -k winws.exe`, false},
	}
	for _, s := range services {
		if got := isConflictService(s.image); got != s.want {
			t.Errorf("service %s (%s) = %v, want %v", s.name, s.image, got, s.want)
		}
	}
}

func TestStaleDriver(t *testing.T) {
	present := map[string]bool{`c:\bypass\bin\windivert64.sys`: true, `c:\windows\system32\drivers\windivert64.sys`: true}
	exists := func(p string) bool { return present[strings.ToLower(p)] }
	cases := []struct {
		image    string
		disabled bool
		want     bool
	}{
		{`\??\C:\bypass\bin\WinDivert64.sys`, false, false},
		{`\??\C:\old\removed\WinDivert64.sys`, false, true},
		{`\??\C:\bypass\bin\WinDivert64.sys`, true, true},
		{`\SystemRoot\System32\drivers\WinDivert64.sys`, false, false},
		{`system32\drivers\WinDivert64.sys`, false, false},
		{`system32\drivers\gone.sys`, false, true},
		{`%SystemRoot%\System32\drivers\WinDivert64.sys`, false, false},
		{`%SystemRoot%\System32\drivers\gone.sys`, false, true},
		{`%ProgramData%\bypass\WinDivert64.sys`, false, false},
		{`drivers\WinDivert64.sys`, false, false},
		{``, false, false},
	}
	for _, c := range cases {
		if got := staleDriver(c.image, c.disabled, `C:\Windows`, exists); got != c.want {
			t.Errorf("staleDriver(%q, %v) = %v, want %v", c.image, c.disabled, got, c.want)
		}
	}
}

func TestShouldDeleteDriverService(t *testing.T) {
	own := `C:\Users\Admin\AppData\Local\Evasion\runtime\WinDivert64.sys`
	present := map[string]bool{
		strings.ToLower(own):            true,
		`c:\bypass\bin\windivert64.sys`: true,
	}
	exists := func(p string) bool { return present[strings.ToLower(p)] }
	cases := []struct {
		name, image string
		disabled    bool
		want        bool
	}{
		{"WinDivert14", `\??\C:\bypass\bin\WinDivert64.sys`, false, true},
		{"WinDivert1.4", `\??\C:\bypass\bin\WinDivert64.sys`, false, true},
		{"WinDivert", `\??\` + own, false, false},
		{"WinDivert", `\??\` + own, true, true},
		{"WinDivert", `\??\C:\bypass\bin\WinDivert64.sys`, false, true},
		{"WinDivert", `\??\C:\missing\WinDivert64.sys`, false, true},
	}
	for _, c := range cases {
		if got := shouldDeleteDriverService(c.name, c.image, own, c.disabled, `C:\Windows`, exists); got != c.want {
			t.Errorf("shouldDeleteDriverService(%q, %q, disabled=%v) = %v, want %v", c.name, c.image, c.disabled, got, c.want)
		}
	}
}

func TestConflictSummary(t *testing.T) {
	if s := (conflictReport{}).summary(); s != "" {
		t.Fatalf("empty report = %q", s)
	}
	s := conflictReport{Stopped: []string{"winws.exe"}, Failed: []string{"служба zapret"}}.summary()
	if !strings.Contains(s, "winws.exe") || !strings.Contains(s, "служба zapret") {
		t.Fatalf("summary = %q", s)
	}
}
