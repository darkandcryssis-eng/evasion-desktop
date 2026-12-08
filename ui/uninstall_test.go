package main

import (
	"runtime"
	"strings"
	"testing"
)

func TestUninstallScript(t *testing.T) {
	data, exe := `C:\Users\Иван\AppData\Local\Evasion`, `C:\Users\Иван\Desktop\Evasion.exe`
	if runtime.GOOS != "windows" {
		data, exe = "/home/u/Evasion", "/home/u/Evasion.exe"
	}
	text, err := uninstallScript(4242, data, exe)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`PID eq 4242`, `rmdir /s /q "` + data + `"`, `del /f /q "` + exe + `"`, "sc delete WinDivert"} {
		if !strings.Contains(text, want) {
			t.Errorf("в сценарии нет %q", want)
		}
	}
	if strings.Index(text, "rmdir") < strings.Index(text, ":gone") {
		t.Error("файлы удаляются до выхода Evasion")
	}
	for _, bad := range []string{data + `" & del C:\`, "relative", data + "%TEMP%"} {
		if _, err := uninstallScript(1, bad, exe); err == nil {
			t.Errorf("путь %q должен быть отклонён", bad)
		}
	}
}
