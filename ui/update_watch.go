package main

import (
	"bytes"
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
	updateWatchFlag           = "--update-watch"
	updateReadyFlag           = "--update-ready="
	updateRolledBackFlag      = "--update-rolled-back"
	updateDirPrefix           = ".evasion-update-"
	updateVerifiedSuffix      = ".verified"
	updateVerificationTimeout = 60 * time.Second
)

var (
	errUpdateUnconfirmed       = errors.New("не удалось подтвердить запуск новой версии; предыдущая копия сохранена")
	errUpdateExitedBeforeReady = errors.New("новая версия завершилась до проверки готовности движка")
)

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
			// Wails can exit successfully if it forwarded to an existing window.
			// Only the candidate's own engine may acknowledge readiness.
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
	ctx, cancel := context.WithTimeout(context.Background(), updateVerificationTimeout)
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
		if killErr := cmd.Process.Kill(); killErr != nil && !errors.Is(killErr, os.ErrProcessDone) {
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

func (a *App) confirmUpdateEngine(ctx, engineCtx context.Context, exe, dir string, resume resumeState) {
	verifyCtx, cancel := context.WithTimeout(ctx, updateVerificationTimeout)
	defer cancel()
	if a.runUpdateProbe(verifyCtx, dir) {
		go removeUpdateBackupLater(exe, time.Second, 3*time.Minute)
		a.resumeAfterUpdate(ctx, engineCtx, resume)
	}
}

func (a *App) updateExitError() error {
	if a.updatePending.Load() {
		return errUpdateExitedBeforeReady
	}
	return nil
}

func (a *App) runUpdateProbe(ctx context.Context, dir string) bool {
	a.lifecycle.Lock()
	if ctx.Err() != nil || a.shuttingDown || a.engine.active() {
		a.lifecycle.Unlock()
		return false
	}
	a.updateProbe = true
	a.lifecycle.Unlock()
	defer func() {
		a.lifecycle.Lock()
		a.updateProbe = false
		a.lifecycle.Unlock()
	}()

	l, err := resolveLayout()
	if err != nil || installPayload(l) != nil || prepareEngine(l) != nil {
		return false
	}
	removeStaleWinDivertService()
	cmd := exec.CommandContext(ctx, l.Engine, "run", "--update-probe", "--config", l.Config)
	cmd.Dir = l.Base
	hideConsole(cmd)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Start(); err != nil {
		return false
	}
	assignEngineJob(cmd)
	if cmd.Wait() != nil {
		return false
	}
	a.lifecycle.Lock()
	defer a.lifecycle.Unlock()
	if a.shuttingDown || !confirmUpdateProbe(ctx, dir, stdout.Bytes()) {
		return false
	}
	a.updatePending.Store(false)
	return true
}

func confirmUpdateProbe(ctx context.Context, dir string, stdout []byte) bool {
	probe := newEngineManager()
	probe.phase = phaseStarting
	probe.ready = make(chan struct{})
	probe.readStdout(bytes.NewReader(stdout))
	return probe.isVerifiedReady() && ctx.Err() == nil && signalUpdateReady(dir) == nil
}
