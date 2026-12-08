package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Uninstall убирает Evasion с компьютера: останавливает обход, откатывает
// системные правки движка (hosts, правила брандмауэра), снимает автозапуск и
// закрывает программу. Службу WinDivert, папку данных и сам Evasion.exe
// удаляет отложенный сценарий: пока программа работает, они заняты.
func (a *App) Uninstall() error {
	if runtime.GOOS != "windows" {
		return errors.New("удаление доступно только в Windows")
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("не удалось определить путь к Evasion.exe: %w", err)
	}
	l, err := resolveLayout()
	if err != nil {
		return err
	}
	_ = a.StopGameFilter()
	_ = a.StopEngine()
	if err := engineCleanup(l); err != nil {
		return fmt.Errorf("не удалось откатить системные изменения, удаление отменено: %w", err)
	}
	if err := setStartupTask(false, exe); err != nil {
		return fmt.Errorf("не удалось снять автозапуск, удаление отменено: %w", err)
	}
	script, err := writeUninstallScript(os.TempDir(), os.Getpid(), l.Base, exe)
	if err != nil {
		return err
	}
	if err := startDetached(script); err != nil {
		return fmt.Errorf("не удалось запустить удаление файлов: %w", err)
	}
	a.ExitApplication()
	return nil
}

// engineCleanup — `evasion cleanup` в папке данных: движок сам снимает то, что
// записал в журнал системных изменений. Нет движка — нечего и откатывать.
func engineCleanup(l layout) error {
	if _, err := os.Stat(l.Engine); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, l.Engine, "cleanup")
	cmd.Dir = l.Base
	hideConsole(cmd)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// uninstallScript ждёт выхода Evasion (до минуты), затем удаляет службу
// WinDivert, если её не держит другая программа, папку данных, Evasion.exe и
// себя.
func uninstallScript(pid int, data, exe string) (string, error) {
	for _, p := range []string{data, exe} {
		if !filepath.IsAbs(p) || strings.ContainsAny(p, "\"%\r\n^&|<>") {
			return "", fmt.Errorf("путь %q нельзя безопасно передать сценарию удаления", p)
		}
	}
	lines := []string{
		"@echo off",
		"chcp 65001 >nul",
		"set n=0",
		":wait",
		fmt.Sprintf(`tasklist /FI "PID eq %d" /NH 2>nul | find " %d " >nul || goto gone`, pid, pid),
		"set /a n+=1",
		"if %n% geq 60 goto gone",
		"ping -n 2 127.0.0.1 >nul",
		"goto wait",
		":gone",
		"sc stop WinDivert >nul 2>&1",
		"ping -n 2 127.0.0.1 >nul",
		`sc query WinDivert 2>nul | find "RUNNING" >nul || sc delete WinDivert >nul 2>&1`,
		fmt.Sprintf(`rmdir /s /q "%s"`, data),
		fmt.Sprintf(`del /f /q "%s"`, exe),
		`del /f /q "%~f0"`,
	}
	return strings.Join(lines, "\r\n") + "\r\n", nil
}

func writeUninstallScript(dir string, pid int, data, exe string) (string, error) {
	text, err := uninstallScript(pid, data, exe)
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, fmt.Sprintf("evasion-uninstall-%d.cmd", pid))
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		return "", fmt.Errorf("не удалось записать сценарий удаления: %w", err)
	}
	return path, nil
}

// startDetached запускает сценарий так, чтобы он пережил выход Evasion.
func startDetached(script string) error {
	cmd := exec.Command("cmd.exe", "/c", script)
	cmd.Dir = filepath.Dir(script)
	hideConsole(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}
