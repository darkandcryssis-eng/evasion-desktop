package main

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fitting-1c/evasion-ui/internal/rulesbundle"
	"github.com/fitting-1c/evasion-ui/internal/tgproxy"
)

// rulesMirrors — список зеркал для подписанного rules-bundle.json; можно
// переопределить через -ldflags "-X main.rulesMirrors=https://a,https://b".
// Пустое значение использует rulesbundle.DefaultMirrorBases.
var rulesMirrors = ""

// rulesPublicKey — Ed25519 публичный ключ канала правил (отдельный от ключа
// бинарных релизов updatePublicKey).
var rulesPublicKey = rulesbundle.RulesPublicKey

const (
	rulesFirstCheckDelay = 15 * time.Second
	rulesRefreshInterval = 6 * time.Hour
	rulesFetchTimeout    = 30 * time.Second
)

// RulesState — состояние активного пакета правил для UI и диагностики.
type RulesState struct {
	Version         int    `json:"version"`
	Source          string `json:"source"`
	Digest          string `json:"digest"`
	IssuedAt        string `json:"issuedAt"`
	ExpiresAt       string `json:"expiresAt"`
	Stale           bool   `json:"stale"`
	CanRollback     bool   `json:"canRollback"`
	RejectedVersion int    `json:"rejectedVersion,omitempty"`
	ActivePath      string `json:"activePath,omitempty"`
	LastMirror      string `json:"lastMirror,omitempty"`
	LastError       string `json:"lastError,omitempty"`
	CheckedAt       string `json:"checkedAt,omitempty"`
}

type rulesManager struct {
	mu      sync.Mutex
	store   *rulesbundle.Store
	fetcher *rulesbundle.Fetcher
	state   RulesState
	active  *rulesbundle.Bundle
	onApply func(*rulesbundle.Bundle)
}

func newRulesManager(dir string) *rulesManager {
	if strings.TrimSpace(dir) == "" {
		dir = filepath.Join(dataDir(), "rules")
	}
	mirrors := splitMirrorList(rulesMirrors)
	if len(mirrors) == 0 {
		mirrors = rulesbundle.DefaultMirrorBases
	}
	store := rulesbundle.NewStore(dir, rulesPublicKey)
	fetcher := rulesbundle.NewFetcher(mirrors)
	fetcher.Validate = store.ValidateCandidate
	m := &rulesManager{
		store:   store,
		fetcher: fetcher,
		onApply: applyBundleToUI,
	}
	m.loadInitial()
	return m
}

func splitMirrorList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func applyBundleToUI(b *rulesbundle.Bundle) {
	if b == nil {
		return
	}
	applyRuGuardRules(b.RuGuard.Zones, b.RuGuard.Services)
	if len(b.SNICandidates.TelegramFronting) > 0 {
		tgproxy.SetFrontingSNIs(b.SNICandidates.TelegramFronting)
	}
}

func (m *rulesManager) loadInitial() {
	b, st, err := m.store.LoadActive()
	m.mu.Lock()
	if err != nil {
		m.state.LastError = err.Error()
		m.mu.Unlock()
		return
	}
	m.active = b
	m.state = rulesStateFromStatus(st, m.state.LastMirror, "")
	apply := m.onApply
	m.mu.Unlock()
	if apply != nil {
		apply(b)
	}
}

func rulesStateFromStatus(st rulesbundle.Status, mirror, lastErr string) RulesState {
	if lastErr == "" {
		lastErr = st.LastError
	}
	return RulesState{
		Version:         st.Version,
		Source:          st.Source,
		Digest:          st.Digest,
		IssuedAt:        st.IssuedAt,
		ExpiresAt:       st.ExpiresAt,
		Stale:           st.Stale,
		CanRollback:     st.CanRollback,
		RejectedVersion: st.RejectedVersion,
		ActivePath:      st.ActivePath,
		LastMirror:      mirror,
		LastError:       lastErr,
	}
}

func (m *rulesManager) Status() RulesState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state
}

func (m *rulesManager) ActiveBundlePath() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state.ActivePath
}

// Refresh fetches a newer signed rules-bundle.json from the configured mirrors,
// verifies its Ed25519 signature and TTL, persists it atomically, and applies
// it to UI subsystems. On offline or verification failure, the last-known-good
// bundle remains active.
func (m *rulesManager) Refresh(ctx context.Context) (RulesState, error) {
	fetchCtx, cancel := context.WithTimeout(ctx, rulesFetchTimeout)
	defer cancel()

	raw, sig, mirror, err := m.fetcher.Fetch(fetchCtx)
	checkedAt := time.Now().UTC().Format(time.RFC3339)
	if err != nil {
		m.mu.Lock()
		m.state.CheckedAt = checkedAt
		m.state.LastError = err.Error()
		if m.active != nil {
			m.state.Stale = m.active.IsExpired(time.Now().UTC())
		}
		st := m.state
		m.mu.Unlock()
		return st, err
	}

	b, _, err := m.store.ApplySigned(raw, sig)
	if err != nil {
		m.mu.Lock()
		m.state.CheckedAt = checkedAt
		m.state.LastMirror = mirror
		m.state.LastError = err.Error()
		st := m.state
		m.mu.Unlock()
		return st, err
	}
	status := m.store.Status()

	m.mu.Lock()
	m.active = b
	m.state = rulesStateFromStatus(status, mirror, "")
	m.state.CheckedAt = checkedAt
	apply := m.onApply
	st := m.state
	m.mu.Unlock()

	if apply != nil {
		apply(b)
	}
	return st, nil
}

// Rollback reverts to the previous verified bundle (or embedded bootstrap) and
// marks the rolled-back version as rejected so it is not re-applied.
func (m *rulesManager) Rollback() (RulesState, error) {
	b, status, err := m.store.Rollback()
	if err != nil {
		m.mu.Lock()
		m.state.LastError = err.Error()
		st := m.state
		m.mu.Unlock()
		return st, err
	}

	m.mu.Lock()
	m.active = b
	m.state = rulesStateFromStatus(status, m.state.LastMirror, "")
	apply := m.onApply
	st := m.state
	m.mu.Unlock()

	if apply != nil {
		apply(b)
	}
	return st, nil
}

func (a *App) startRulesUpdater(ctx context.Context) {
	if a.rules == nil {
		return
	}
	go func() {
		timer := time.NewTimer(rulesFirstCheckDelay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		_, _ = a.rules.Refresh(ctx)

		ticker := time.NewTicker(rulesRefreshInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = a.rules.Refresh(ctx)
			}
		}
	}()
}

// RulesStatus returns the active signed rules bundle status.
func (a *App) RulesStatus() RulesState {
	if a.rules == nil {
		return RulesState{}
	}
	return a.rules.Status()
}

// RefreshRules triggers an immediate signed rules bundle refresh from mirrors.
func (a *App) RefreshRules() (RulesState, error) {
	if a.rules == nil {
		return RulesState{}, nil
	}
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	return a.rules.Refresh(ctx)
}

// RollbackRules reverts the active rules bundle to the previous known-good
// version or embedded bootstrap.
func (a *App) RollbackRules() (RulesState, error) {
	if a.rules == nil {
		return RulesState{}, nil
	}
	return a.rules.Rollback()
}
