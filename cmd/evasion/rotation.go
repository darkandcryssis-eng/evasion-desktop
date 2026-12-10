package main

import (
	"log/slog"
	"path/filepath"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/proxy"
	"github.com/fitting-1c/evasion/internal/rotationstore"
	"github.com/fitting-1c/evasion/internal/vantage"
)

const (
	rotationSaveInterval    = 2 * time.Second
	rotationNetworkInterval = 30 * time.Second
)

func startRotationPersistence(provider proxy.MultiGroupProvider, logger *slog.Logger, evolver *discordEvolver) func() {
	store := rotationstore.New(filepath.Join(defaultStateDir, "rotation.json"))
	var emptyFingerprintLogged sync.Once
	currentFingerprint := func() (string, bool) {
		fingerprint, err := vantage.Fingerprint(vantage.SystemInterfaces())
		if err == nil && fingerprint != "" {
			return fingerprint, true
		}
		emptyFingerprintLogged.Do(func() {
			logger.Info("сохранение стратегий отключено: отпечаток сети пуст")
		})
		return "", false
	}
	fingerprint, _ := currentFingerprint()
	resetRotationNetwork(provider, store, fingerprint, logger, evolver)
	lastSaved := provider.ActiveStrategies()
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		saveTicker := time.NewTicker(rotationSaveInterval)
		defer saveTicker.Stop()

		save := func(fp string) bool {
			if fp == "" {
				return false
			}
			if err := store.Save(fp, provider.ActiveStrategies(), time.Now()); err != nil {
				logger.Warn("не удалось сохранить активные стратегии", "ошибка", err)
				return false
			}
			return true
		}
		for {
			select {
			case <-saveTicker.C:
				next, _ := currentFingerprint()
				if next != fingerprint {
					fingerprint = next
					resetRotationNetwork(provider, store, fingerprint, logger, evolver)
					lastSaved = provider.ActiveStrategies()
					continue
				}
				active := provider.ActiveStrategies()
				if !sameStrategies(active, lastSaved) && save(fingerprint) {
					lastSaved = active
				}
			case <-stop:
				if next, _ := currentFingerprint(); next == fingerprint {
					save(fingerprint)
				}
				return
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() { close(stop) })
		<-done
	}
}

func resetRotationNetwork(provider proxy.MultiGroupProvider, store *rotationstore.Store, fingerprint string, logger *slog.Logger, evolver *discordEvolver) {
	if evolver != nil {
		evolver.networkMu.Lock()
		defer evolver.networkMu.Unlock()
	}
	provider.ResetNetwork()
	if evolver != nil {
		evolver.syncNetwork(fingerprint)
	}
	if fingerprint != "" {
		restoreRotation(provider, store, fingerprint, logger)
	}
}

func restoreRotation(provider proxy.MultiGroupProvider, store *rotationstore.Store, fingerprint string, logger *slog.Logger) {
	active, err := store.Load(fingerprint)
	if err != nil {
		logger.Warn("не удалось загрузить активные стратегии", "ошибка", err)
		return
	}
	for group, id := range active {
		provider.SetActive(group, id)
	}
}

func sameStrategies(a, b map[string]core.StrategyID) bool {
	if len(a) != len(b) {
		return false
	}
	for group, id := range a {
		if b[group] != id {
			return false
		}
	}
	return true
}
