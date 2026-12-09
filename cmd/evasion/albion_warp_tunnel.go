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
	"strconv"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/internal/config"
	"github.com/fitting-1c/evasion/internal/tunnel"
	"github.com/fitting-1c/evasion/internal/warp"
)

// Устройство и туннель WARP для игрового маршрута Albion. Других потребителей
// WARP в движке нет: сайты, Discord, YouTube и Telegram идут только под обход.
const (
	warpPortWait      = 3 * time.Second
	warpProbeAddr     = "1.1.1.1:443"
	warpRegisterHost  = "api.cloudflareclient.com"
	warpRegisterTries = 8
	warpRegisterWait  = 12 * time.Second
	// warpProvenWait — сколько ждать рукопожатия на проверенном адресе.
	// WireGuard повторяет рукопожатие через 5 с: за 3 с одна потерянная
	// посылка отбрасывала рабочий адрес и запускала перебор всех портов.
	warpProvenWait = 7 * time.Second
)

// warpAttemptWait — ожидание рукопожатия на один адрес: проверенному адресу
// даётся время на повтор рукопожатия.
func warpAttemptWait(portWait time.Duration, only string) time.Duration {
	if only != "" {
		return max(portWait, warpProvenWait)
	}
	return portWait
}

// warpReserveBatch — сколько портов WARP пробуется одновременно: по одному
// перебор 41 порта занимал до двух минут на каждую маскировку.
const warpReserveBatch = 8

// errWARPRegister — устройство WARP не зарегистрировалось. Маскировка туннеля
// на регистрацию не влияет, поэтому перебор профилей при ней бесполезен.
var errWARPRegister = errors.New("регистрация")

var warpAccountLocks sync.Map

// warpAccountFor возвращает учётную запись WARP из файла. Если её нет, берёт
// устройство из запаса, потом регистрирует новое, а если Cloudflare не
// регистрирует — берёт файл WireGuard владельца. Запись сохраняется.
func warpAccountFor(ctx context.Context, path, stateFile string, logger *slog.Logger) (*warp.Account, error) {
	// Заготовка и туннель могут взять устройство одновременно: без замка
	// зарегистрировались бы два, и файл достался бы не тому, что в туннеле.
	lock, _ := warpAccountLocks.LoadOrStore(path, &sync.Mutex{})
	lock.(*sync.Mutex).Lock()
	defer lock.(*sync.Mutex).Unlock()
	acc, err := loadWARPAccount(path)
	if err != nil {
		if spare, ok := takeWARPPoolAccount(filepath.Dir(path)); ok {
			if err = saveWARPAccount(path, spare); err != nil {
				return nil, err
			}
			logger.Info(warpOwner(stateFile) + ": WARP устройство взято из запаса")
			return spare, nil
		}
		logger.Info(warpOwner(stateFile) + ": WARP регистрация устройства")
		// Провайдер может резать сам узел регистрации по имени. Он входит в
		// радиус обхода, и каждый срыв сдвигает ротацию стратегий, поэтому
		// попыток несколько и каждая короткая.
		for attempt := 1; attempt <= warpRegisterTries; attempt++ {
			rctx, cancel := context.WithTimeout(ctx, warpRegisterWait)
			transport := &http.Transport{TLSHandshakeTimeout: warpRegisterWait / 2, DisableKeepAlives: true}
			acc, err = warpRegister(rctx, &http.Client{Timeout: warpRegisterWait, Transport: transport})
			cancel()
			transport.CloseIdleConnections()
			if err == nil || ctx.Err() != nil {
				break
			}
			logger.Info(warpOwner(stateFile)+": WARP регистрация не прошла, повтор на другой стратегии", "попытка", attempt, "err", err)
		}
		if err != nil {
			imported, ierr := takeWARPImport(filepath.Dir(path))
			if ierr != nil {
				return nil, fmt.Errorf("%w: %w", errWARPRegister, err)
			}
			logger.Info(warpOwner(stateFile)+": WARP регистрация не прошла, взят файл "+warpImportFile, "err", err)
			acc = imported
		}
		if err = saveWARPAccount(path, acc); err != nil {
			return nil, err
		}
	}
	return acc, nil
}

func openWARPTunnelFile(ctx context.Context, dir, stateFile string, portWait time.Duration, parallelBatch int, obfs tunnel.Obfuscation, only string, verifyUDP bool, logger *slog.Logger) (*tunnel.Tunnel, error) {
	path := filepath.Join(dir, stateFile)
	acc, err := warpAccountFor(ctx, path, stateFile, logger)
	if err != nil {
		return nil, err
	}
	started := time.Now()
	quiet := slog.New(slog.DiscardHandler)
	opts := tunnel.Options{Account: acc, Logger: quiet, Obfuscation: obfs, VerifyUDP: verifyUDP}
	var tn *tunnel.Tunnel
	if only != "" {
		// Пара, с которой WARP уже поднялся у другого туннеля этой программы.
		logger.Info(warpOwner(stateFile)+": WARP пробуется на проверенном адресе", "пир", only, "маскировка", obfuscationLabel(obfs))
		if tn, err = tunnel.OpenWithFallbackEndpoints(ctx, opts, []string{only}, warpAttemptWait(portWait, only), 1); err != nil {
			return nil, fmt.Errorf("проверенный адрес WARP не ответил: %w", err)
		}
	} else {
		ports := warpPorts(acc.PeerEndpoint)
		logger.Info(warpOwner(stateFile)+": перебор портов WARP", "портов", len(ports), "параллельно", max(1, parallelBatch), "пир", acc.PeerEndpoint, "маскировка", obfuscationLabel(obfs))
		if tn, err = tunnel.OpenWithFallbackParallel(ctx, opts, ports, portWait, parallelBatch); err != nil {
			return nil, fmt.Errorf("провайдер не пропускает WARP ни на одном порту: %w", err)
		}
	}
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	conn, err := tn.DialContext(pctx, "tcp", warpProbeAddr)
	cancel()
	if err != nil {
		_ = tn.Close()
		return nil, fmt.Errorf("туннель поднят, но соединение через него не проходит: %w", err)
	}
	_ = conn.Close()
	// Рабочий порт запоминается: следующий подъём начнётся с него.
	if endpoint := tn.Endpoint(); endpoint != "" && endpoint != acc.PeerEndpoint {
		acc.PeerEndpoint = endpoint
		if err := saveWARPAccount(path, acc); err != nil {
			logger.Warn(warpOwner(stateFile)+": WARP рабочий порт не сохранён", "err", err)
		}
	}
	startWARPPoolFill(dir, tn.DialContext, logger)
	logger.Info(warpOwner(stateFile)+": WARP туннель готов", "пир", tn.Endpoint(), "маскировка", obfuscationLabel(obfs), "подъём_мс", time.Since(started).Milliseconds())
	return tn, nil
}

func obfuscationLabel(o tunnel.Obfuscation) string {
	if o.Name != "" {
		return o.Name
	}
	if o.Junk > 0 {
		return "junk"
	}
	return "нет"
}

// addWARPRegistrationHost вносит узел регистрации WARP в радиус обхода: там,
// где провайдер режет его по имени, без приёма резерв не поднять вовсе.
func addWARPRegistrationHost(cfg *config.Config) {
	for _, group := range []string{"discord_cdn", "discord"} {
		hosts, ok := cfg.Groups[group]
		if !ok {
			continue
		}
		for _, host := range hosts {
			if host == warpRegisterHost {
				return
			}
		}
		cfg.Groups[group] = append(hosts, warpRegisterHost)
		return
	}
}

// warpPorts ставит первым порт, на котором туннель поднимался в прошлый раз.
func warpPorts(endpoint string) []int {
	ports := tunnel.WARPFallbackPorts
	_, text, err := net.SplitHostPort(endpoint)
	if err != nil {
		return ports
	}
	saved, err := strconv.Atoi(text)
	if err != nil || saved == ports[0] {
		return ports
	}
	out := []int{saved}
	for _, port := range ports {
		if port != saved {
			out = append(out, port)
		}
	}
	return out
}

func loadWARPAccount(path string) (*warp.Account, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return warp.UnmarshalAccount(data)
}

func saveWARPAccount(path string, acc *warp.Account) error {
	data, err := acc.Marshal()
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return fmt.Errorf("создание каталога состояния: %w", err)
	}
	if err = os.WriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("сохранение устройства WARP: %w", err)
	}
	return nil
}

// warpOwner — чей это туннель, для подписи в журнале.
func warpOwner(stateFile string) string {
	switch stateFile {
	case discordVoiceWARPStateFile, discordVoiceWARPSpareFile:
		return "голос Discord"
	case metaWARPStateFile:
		return "резерв Instagram"
	case telegramCallWARPStateFile:
		return "звонки Telegram"
	}
	return "маршрут Albion"
}
