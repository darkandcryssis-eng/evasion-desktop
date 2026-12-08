package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	updateWatchFlag      = "--update-watch"
	updateReadyFlag      = "--update-ready="
	updateRolledBackFlag = "--update-rolled-back"
	updateDirPrefix      = ".evasion-update-"
	updateVerifiedSuffix = ".verified"
	updateWindowTimeout  = 60 * time.Second
)

var errUpdateUnconfirmed = errors.New("не удалось подтвердить запуск новой версии; предыдущая копия сохранена")

func isUpdateStageName(name string) bool {
	suffix, prefixed := strings.CutPrefix(name, updateDirPrefix)
	_, err := strconv.ParseUint(suffix, 10, 32)
	return prefixed && err == nil
}

func updateReadyDir(exe string, args []string, version string) string {
	for _, arg := range args {
		value, ok := strings.CutPrefix(arg, updateReadyFlag)
		if !ok {
			continue
		}
		dir, want, ok := strings.Cut(value, ":")
		if !ok || !isUpdateStageName(dir) || version != "" && version != want {
			return ""
		}
		if _, ok := parseVersion(want); !ok {
			return ""
		}
		return filepath.Join(filepath.Dir(exe), dir)
	}
	return ""
}

func cleanUpdateDir(dir string) {
	_ = os.Remove(filepath.Join(dir, "download.exe"))
	_ = os.Remove(filepath.Join(dir, "ready"))
	_ = os.Remove(dir)
}

func signalUpdateReady(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return errUpdateUnconfirmed
	}
	if err := os.Mkdir(filepath.Join(dir, "ready"), 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return nil
}

func waitForUpdateWindow(ctx context.Context, dir string, exited <-chan error) error {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if info, err := os.Lstat(filepath.Join(dir, "ready")); err == nil && info.IsDir() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-exited:
			if err != nil {
				if info, statErr := os.Lstat(filepath.Join(dir, "ready")); statErr == nil && info.IsDir() {
					return nil
				}
				return err
			}
			// Wails exits successfully when it forwards to an existing window.
			// That window can acknowledge readiness on behalf of this launch.
			exited = nil
		case <-ticker.C:
		}
	}
}

func verifyUpdatedCopy(exe, dir string, args []string) error {
	cmd := exec.Command(exe, args...)
	if err := cmd.Start(); err != nil {
		return err
	}
	exited, finished := make(chan error, 1), make(chan struct{})
	var exitErr error
	go func() {
		exitErr = cmd.Wait()
		close(finished)
		exited <- exitErr
	}()
	ctx, cancel := context.WithTimeout(context.Background(), updateWindowTimeout)
	defer cancel()
	err := waitForUpdateWindow(ctx, dir, exited)
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	select {
	case <-finished:
		if exitErr == nil {
			return errUpdateUnconfirmed
		}
	default:
		if killErr := cmd.Process.Kill(); killErr != nil {
			return errors.Join(errUpdateUnconfirmed, killErr)
		}
		<-finished
	}
	return err
}

func watchUpdatedCopy(old string, args []string) error {
	exe, ok := strings.CutSuffix(old, ".old")
	if !ok || len(args) < 2 || !strings.HasPrefix(args[0], updatedFromFlag) {
		return errUpdateUnconfirmed
	}
	dir := updateReadyDir(exe, args[1:2], "")
	if dir == "" {
		return errUpdateUnconfirmed
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return errUpdateUnconfirmed
	}
	defer cleanUpdateDir(dir)
	if !waitForPreviousCopy(args[:1]) {
		return rollbackUpdate(old, exe, errors.New("предыдущая версия не завершилась"))
	}
	var resumeArgs []string
	if resume, ok := parseResume(args[1:]); ok {
		resumeArgs = append(resumeArgs, resume.arg())
	}
	candidateArgs := append([]string{args[1]}, resumeArgs...)
	failure := verifyUpdatedCopy(exe, dir, candidateArgs)
	if failure == nil {
		_, version, _ := strings.Cut(args[1], ":")
		// The running candidate may already have saved new routing state.
		if err := writeInstalledVersion(dataDir(), version); err != nil {
			return err
		}
	}
	return finishWatchedUpdate(old, exe, resumeArgs, failure, launchUpdatedCopy)
}

func finishWatchedUpdate(old, exe string, args []string, failure error, launch func(string, ...string) error) error {
	if failure == nil {
		if err := os.Remove(old); err != nil && !errors.Is(err, os.ErrNotExist) {
			// Windows can keep this watcher's executable locked until exit.
			marker, err := os.OpenFile(old+updateVerifiedSuffix, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				return err
			}
			return marker.Close()
		}
		return nil
	}
	if errors.Is(failure, errUpdateUnconfirmed) {
		return failure
	}
	if err := os.Rename(old, exe); err != nil {
		return errors.Join(failure, fmt.Errorf("не удалось восстановить предыдущую версию: %w", err))
	}
	args = append([]string{updateRolledBackFlag}, args...)
	return errors.Join(failure, launch(exe, args...))
}

func cleanVerifiedUpdateBackup(exe string) {
	if exe == "" {
		return
	}
	old := exe + ".old"
	marker := old + updateVerifiedSuffix
	if info, err := os.Lstat(marker); err != nil || !info.Mode().IsRegular() {
		return
	}
	if err := os.Remove(old); err == nil || errors.Is(err, os.ErrNotExist) {
		_ = os.Remove(marker)
	}
}

// removeUpdateBackupLater удаляет Evasion.exe.old и его маркер, как только
// наблюдатель обновления подтвердил новую версию и завершился: пока он жив,
// Windows держит его файл открытым, и сам себя он удалить не может.
func removeUpdateBackupLater(exe string, every, limit time.Duration) {
	if exe == "" {
		return
	}
	old := exe + ".old"
	marker := old + updateVerifiedSuffix
	for deadline := time.Now().Add(limit); ; {
		if _, err := os.Lstat(marker); err == nil {
			cleanVerifiedUpdateBackup(exe)
		}
		_, oldErr := os.Lstat(old)
		_, markerErr := os.Lstat(marker)
		if errors.Is(oldErr, os.ErrNotExist) && errors.Is(markerErr, os.ErrNotExist) {
			return
		}
		if time.Now().After(deadline) {
			return
		}
		time.Sleep(every)
	}
}

func (a *App) ConfirmUpdateWindowReady() {
	a.readyOnce.Do(func() { close(a.windowReady) })
	a.confirmUpdateArgs(os.Args[1:])
}

func (a *App) confirmUpdateArgs(args []string) {
	exe, err := currentExecutable()
	if err != nil {
		return
	}
	dir := updateReadyDir(exe, args, appVersion)
	if dir == "" {
		return
	}
	timer := time.NewTimer(updateWindowTimeout)
	defer timer.Stop()
	select {
	case <-a.windowReady:
		if signalUpdateReady(dir) == nil {
			go removeUpdateBackupLater(exe, time.Second, 3*time.Minute)
		}
	case <-timer.C:
	}
}
