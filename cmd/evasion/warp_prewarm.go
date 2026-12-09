package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/fitting-1c/evasion/internal/warp"
)

// Заготовка WARP: устройства тех, кто поднимает туннель по требованию (резерв
// сайтов, звонки Telegram), регистрируются в фоне сразу после запуска. Сам
// туннель по-прежнему поднимается только по требованию.
const (
	warpPrewarmDelay = 15 * time.Second
	// Токен команды Cloudflare Zero Trust. По нему регистрируются устройства в
	// запас; после использования файл переименовывается в .used.
	warpTeamTokenFile     = "warp-team-token.txt"
	warpTeamTokenUsedFile = "warp-team-token.txt.used"
	warpTeamDevices       = 5
	warpTeamTokenMax      = 16 << 10
)

// warpRegisterTeam — регистрация в команде Zero Trust; в тестах подменяется.
var warpRegisterTeam = warp.RegisterTeam

// prewarmWARP ждёт delay, пока поднимется обход узла регистрации, потом
// забирает токен Zero Trust и регистрирует устройства из stateFiles.
func prewarmWARP(ctx context.Context, dir string, stateFiles []string, delay time.Duration, logger *slog.Logger) {
	if len(stateFiles) == 0 {
		return
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(delay):
	}
	consumeWARPTeamToken(ctx, dir, logger)
	ready := 0
	for _, f := range stateFiles {
		if _, err := warpAccountFor(ctx, filepath.Join(dir, f), f, logger); err != nil {
			if ctx.Err() != nil {
				return
			}
			logger.Warn(warpOwner(f)+": заготовка WARP не удалась, устройство зарегистрируется при подъёме туннеля", "err", err)
			continue
		}
		ready++
	}
	logger.Info("заготовка WARP: устройства готовы", "готово", ready, "всего", len(stateFiles))
}

// consumeWARPTeamToken регистрирует по токену Zero Trust до warpTeamDevices
// устройств в запас. Если прошло хотя бы одно, токен помечается
// использованным: он живёт недолго, и повторять его при каждом запуске
// бесполезно. Возвращает число добавленных устройств.
func consumeWARPTeamToken(ctx context.Context, dir string, logger *slog.Logger) int {
	path := filepath.Join(dir, warpTeamTokenFile)
	data, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			logger.Warn("Zero Trust: файл токена не прочитан", "файл", warpTeamTokenFile, "err", err)
		}
		return 0
	}
	if len(data) > warpTeamTokenMax {
		logger.Warn("Zero Trust: файл токена слишком большой, пропущен", "файл", warpTeamTokenFile, "байт", len(data))
		return 0
	}
	token := string(data)
	added := 0
	for added < warpTeamDevices {
		rctx, cancel := context.WithTimeout(ctx, warpRegisterWait)
		transport := &http.Transport{TLSHandshakeTimeout: warpRegisterWait / 2, DisableKeepAlives: true}
		acc, err := warpRegisterTeam(rctx, &http.Client{Timeout: warpRegisterWait, Transport: transport}, token)
		cancel()
		transport.CloseIdleConnections()
		if err != nil {
			if ctx.Err() == nil {
				logger.Warn("Zero Trust: устройство не зарегистрировано", "добавлено", added, "err", err)
			}
			break
		}
		name := "team-" + strconv.FormatInt(time.Now().UnixNano(), 10) + ".json"
		if err := saveWARPAccount(filepath.Join(dir, warpPoolDir, name), acc); err != nil {
			logger.Warn("Zero Trust: устройство не сохранено", "err", err)
			break
		}
		added++
	}
	if added == 0 {
		return 0
	}
	if err := os.Rename(path, filepath.Join(dir, warpTeamTokenUsedFile)); err != nil {
		logger.Warn("Zero Trust: токен не помечен использованным", "err", err)
	}
	logger.Info("Zero Trust: устройства команды добавлены в запас WARP", "добавлено", added)
	return added
}
