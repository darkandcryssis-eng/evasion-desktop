package main

import (
	"runtime"
	"testing"
)

func TestGameProcessList(t *testing.T) {
	root := "/games/"
	if runtime.GOOS == "windows" {
		root = `D:\Games\`
	}
	got := gameProcessList([]string{root + "Zeta.exe", root + "albion.exe", root + "ALBION.exe", root + "chrome.exe", root + "steam.exe", root + "Discord.exe", root + "tool.dll", "relative.exe"})
	if len(got) != 2 || got[0].Name != "albion.exe" || got[1].Name != "Zeta.exe" || got[0].Path != root+"albion.exe" {
		t.Fatalf("список: %+v", got)
	}
}
