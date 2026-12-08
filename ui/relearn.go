package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// forgetNetworkRun запускает в движке команду forget-network (подменяется в
// тестах).
var forgetNetworkRun = func(engine, dir string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, engine, "forget-network", "--json")
	cmd.Dir = dir
	hideConsole(cmd)
	return cmd.CombinedOutput()
}

// relearnExtract распаковывает движок перед командой (подменяется в тестах).
var relearnExtract = extractPayload

// RelearnNetwork стирает выученные для текущей сети способы обхода (Discord,
// YouTube, Telegram, Instagram) и, если обход был включён, запускает его снова:
// движок подбирает способы заново. Настройки, устройства WARP и записи других
// сетей остаются.
func (a *App) RelearnNetwork() (string, error) {
	a.CancelYouTubeTuning()
	a.lifecycle.Lock()
	defer a.lifecycle.Unlock()
	if a.shuttingDown {
		return "", errors.New("приложение закрывается")
	}
	a.tuner.mu.Lock()
	tuning := a.tuner.busy
	a.tuner.mu.Unlock()
	if tuning {
		return "", errors.New("дождитесь окончания проверки YouTube")
	}
	l, err := resolveLayout()
	if err != nil {
		return "", err
	}
	snap := a.engine.snapshot()
	running := snap.Phase == phaseRunning || snap.Phase == phaseStarting
	if err := a.engine.stop(); err != nil {
		return "", err
	}
	if err := relearnExtract(l); err != nil {
		return "", err
	}
	out, err := forgetNetworkRun(l.Engine, l.Base)
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("не удалось стереть выученное: %s", msg)
	}
	var res struct {
		Removed int `json:"removed"`
	}
	_ = json.Unmarshal(out, &res)
	if network := networkFingerprint(); network != "" {
		if err := os.Remove(profilePath(l.Base, network)); err == nil {
			res.Removed++
		}
	}
	msg := "Для этой сети нечего забывать"
	if res.Removed > 0 {
		msg = "Выученное для этой сети стёрто"
	}
	if !running {
		return msg + ". Способы подберутся при включении обхода", nil
	}
	a.engine.resetGuard()
	if err := a.startEngineLocked(snap.Options, true); err != nil {
		return "", fmt.Errorf("%s, но обход не запустился: %w", strings.ToLower(msg[:1])+msg[1:], err)
	}
	return msg + ". Обход перезапущен и подбирает способы заново", nil
}
