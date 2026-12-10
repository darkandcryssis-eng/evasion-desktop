package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/internal/warp"
)

// Запас устройств WARP. Пока туннель жив, программа заранее регистрирует через
// него несколько устройств и держит их в state\warp-pool\. Если Cloudflare
// перестанет регистрировать новые устройства или провайдер закроет узел
// регистрации, новый туннель возьмёт устройство из запаса. Последний резерв —
// файл WireGuard владельца (wgcf), state\warp-import.conf.
const (
	warpPoolDir        = "warp-pool"
	warpImportFile     = "warp-import.conf"
	warpImportUsedFile = "warp-import.conf.used"
	warpPoolSize       = 3
	warpPoolFillEvery  = 6 * time.Hour
	warpPoolFillWait   = 2 * time.Minute
)

var (
	// warpRegister — регистрация устройства; в тестах подменяется.
	warpRegister = warp.Register

	warpPoolMu       sync.Mutex
	warpPoolFilling  = map[string]bool{}
	warpPoolLastFill = map[string]time.Time{}
)

// warpPoolFiles — файлы запаса по порядку: сначала самые старые.
func warpPoolFiles(dir string) []string {
	entries, err := os.ReadDir(filepath.Join(dir, warpPoolDir))
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			out = append(out, filepath.Join(dir, warpPoolDir, e.Name()))
		}
	}
	slices.Sort(out)
	return out
}

// takeWARPPoolAccount забирает из запаса одно исправное устройство. Взятое
// устройство из запаса удаляется: два туннеля на одном ключе мешают друг другу.
// Битые файлы удаляются по пути.
func takeWARPPoolAccount(dir string) (*warp.Account, bool) {
	warpPoolMu.Lock()
	defer warpPoolMu.Unlock()
	for _, path := range warpPoolFiles(dir) {
		acc, err := loadWARPAccount(path)
		if rerr := os.Remove(path); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			continue
		}
		if err == nil {
			return acc, true
		}
	}
	return nil, false
}

// takeWARPImport читает файл WireGuard владельца и помечает его использованным:
// второй туннель на том же ключе сбил бы первый.
func takeWARPImport(dir string) (*warp.Account, error) {
	warpPoolMu.Lock()
	defer warpPoolMu.Unlock()
	path := filepath.Join(dir, warpImportFile)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	acc, err := warp.ParseWireGuardConfig(string(data))
	if err != nil {
		return nil, err
	}
	if err := os.Rename(path, filepath.Join(dir, warpImportUsedFile)); err != nil {
		return nil, fmt.Errorf("файл WARP не помечен использованным: %w", err)
	}
	return acc, nil
}

// fillWARPPool регистрирует устройства, пока в запасе меньше warpPoolSize.
// Возвращает, сколько добавлено. Первая же ошибка останавливает пополнение:
// повтор будет при следующем подъёме туннеля.
func fillWARPPool(ctx context.Context, dir string, register func(context.Context) (*warp.Account, error)) (int, error) {
	added := 0
	for len(warpPoolFiles(dir)) < warpPoolSize {
		if err := ctx.Err(); err != nil {
			return added, err
		}
		acc, err := register(ctx)
		if err != nil {
			return added, err
		}
		if err := saveWARPAccount(newWARPPoolPath(dir, ""), acc); err != nil {
			return added, err
		}
		added++
	}
	return added, nil
}

// newWARPPoolPath — свободное имя файла в запасе. Часы Windows идут шагами
// около миллисекунды, и два устройства подряд получали одно имя: второе
// затирало первое.
func newWARPPoolPath(dir, prefix string) string {
	base := filepath.Join(dir, warpPoolDir, prefix+strconv.FormatInt(time.Now().UnixNano(), 10))
	path := base + ".json"
	for i := 1; ; i++ {
		if _, err := os.Lstat(path); err != nil {
			return path
		}
		path = base + "-" + strconv.Itoa(i) + ".json"
	}
}

// warpPoolFillDue — пора ли пополнять запас этой папки, и отметка о начале.
func warpPoolFillDue(dir string, now time.Time) bool {
	warpPoolMu.Lock()
	defer warpPoolMu.Unlock()
	if warpPoolFilling[dir] {
		return false
	}
	if last, ok := warpPoolLastFill[dir]; ok && now.Sub(last) < warpPoolFillEvery {
		return false
	}
	warpPoolFilling[dir] = true
	warpPoolLastFill[dir] = now
	return true
}

func warpPoolFillDone(dir string) {
	warpPoolMu.Lock()
	delete(warpPoolFilling, dir)
	warpPoolMu.Unlock()
}

// startWARPPoolFill пополняет запас в фоне через поднятый туннель: так узел
// регистрации не зависит от провайдера. Закрытие туннеля просто обрывает
// пополнение.
func startWARPPoolFill(dir string, dial func(context.Context, string, string) (net.Conn, error), logger *slog.Logger) {
	if !warpPoolFillDue(dir, time.Now()) {
		return
	}
	go func() {
		defer warpPoolFillDone(dir)
		ctx, cancel := context.WithTimeout(context.Background(), warpPoolFillWait)
		defer cancel()
		transport := &http.Transport{DialContext: dial, TLSHandshakeTimeout: warpRegisterWait / 2, DisableKeepAlives: true}
		defer transport.CloseIdleConnections()
		client := &http.Client{Timeout: warpRegisterWait, Transport: transport}
		added, err := fillWARPPool(ctx, dir, func(ctx context.Context) (*warp.Account, error) {
			return warpRegister(ctx, client)
		})
		if added > 0 || err != nil {
			logger.Info("WARP запас устройств", "добавлено", added, "в_запасе", len(warpPoolFiles(dir)), "err", err)
		}
	}()
}
