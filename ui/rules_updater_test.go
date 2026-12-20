package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fitting-1c/evasion-ui/internal/tgproxy"
	"github.com/fitting-1c/evasion/rulesbundle"
)

func TestRulesManagerHotUpdateOfflineFallbackAndRollback(t *testing.T) {
	t.Cleanup(func() {
		applyRuGuardRules(nil, nil)
		tgproxy.SetFrontingSNIs(nil)
	})

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)

	b2 := rulesbundle.Bundle{
		SchemaVersion: 1,
		Version:       2,
		IssuedAt:      time.Now().UTC().Format(time.RFC3339),
		TTLSeconds:    3600,
		RuGuard: rulesbundle.RuGuardRules{
			Zones:    []string{".example-ru-ui"},
			Services: []string{"ru-hot.example"},
		},
		SNICandidates: rulesbundle.SNICandidates{
			TelegramFronting: []string{"front-hot.example"},
		},
	}
	raw2, err := json.Marshal(b2)
	if err != nil {
		t.Fatal(err)
	}
	sig2 := ed25519.Sign(priv, rulesbundle.Message(raw2))

	// Mirror 1 serves a forged 64-byte signature; mirror 2 serves valid signed bundle.
	badMirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rules-bundle.json":
			_, _ = w.Write(raw2)
		case "/rules-bundle.json.sig":
			_, _ = w.Write(make([]byte, ed25519.SignatureSize))
		default:
			http.NotFound(w, r)
		}
	}))
	defer badMirror.Close()

	goodMirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rules-bundle.json":
			_, _ = w.Write(raw2)
		case "/rules-bundle.json.sig":
			_, _ = w.Write(sig2)
		default:
			http.NotFound(w, r)
		}
	}))
	defer goodMirror.Close()

	dir := t.TempDir()
	store := rulesbundle.NewStore(dir, pubHex)
	fetcher := rulesbundle.NewFetcher([]string{badMirror.URL, goodMirror.URL})
	fetcher.Validate = store.ValidateCandidate
	mgr := &rulesManager{
		store:   store,
		fetcher: fetcher,
		onApply: applyBundleToUI,
	}
	mgr.loadInitial()

	if st := mgr.Status(); st.Source != rulesbundle.SourceEmbedded || st.Version != 1 {
		t.Fatalf("initial status = %+v, want embedded v1", st)
	}

	// Refresh succeeds via mirror 2 and applies ruguard + active path.
	st, err := mgr.Refresh(context.Background())
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if st.Version != 2 || st.ActivePath == "" {
		t.Fatalf("post-refresh status = %+v", st)
	}
	if !isRussianDomain("app.ru-hot.example") {
		t.Fatal("hot-updated ruguard rule not active in UI")
	}

	// Offline failure preserves LKG v2.
	goodMirror.Close()
	if _, err := mgr.Refresh(context.Background()); err == nil {
		t.Fatal("expected error when all mirrors down")
	}
	if st := mgr.Status(); st.Version != 2 || st.ActivePath == "" {
		t.Fatalf("offline status lost LKG: %+v", st)
	}

	// Rollback returns to embedded bootstrap v1 and clears hot-added ruguard rule.
	st, err = mgr.Rollback()
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if st.Version != 1 || st.Source != rulesbundle.SourceEmbedded || st.RejectedVersion != 2 {
		t.Fatalf("rollback status = %+v", st)
	}
	if isRussianDomain("app.ru-hot.example") {
		t.Fatal("rolled-back ruguard rule still active")
	}
	if !isRussianDomain("vk.com") {
		t.Fatal("built-in ruguard floor weakened after rollback")
	}
}

func TestRulesManagerRejectsInvalidStrategyBeforeSavingOrApplying(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b := rulesbundle.Bundle{
		SchemaVersion: rulesbundle.SchemaVersion,
		Version:       2,
		IssuedAt:      time.Now().UTC().Format(time.RFC3339),
		TTLSeconds:    3600,
		StarterStrategies: []rulesbundle.StarterStrategy{{
			Name:     "missing-branches",
			Strategy: json.RawMessage(`{"rules":[{"direction":"outbound","trigger":{"match":"always"},"action":{"kind":"duplicate"}}]}`),
		}},
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, rulesbundle.Message(raw))
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rules-bundle.json":
			_, _ = w.Write(raw)
		case "/rules-bundle.json.sig":
			_, _ = w.Write(sig)
		default:
			http.NotFound(w, r)
		}
	}))
	defer mirror.Close()

	dir := t.TempDir()
	store := rulesbundle.NewStore(dir, hex.EncodeToString(pub))
	fetcher := rulesbundle.NewFetcher([]string{mirror.URL})
	fetcher.Validate = store.ValidateCandidate
	var applied []int
	mgr := &rulesManager{store: store, fetcher: fetcher, onApply: func(b *rulesbundle.Bundle) {
		applied = append(applied, b.Version)
	}}
	mgr.loadInitial()
	initial := mgr.Status()

	st, err := mgr.Refresh(t.Context())
	if err == nil || !strings.Contains(err.Error(), "bad_arity") {
		t.Fatalf("Refresh error = %v, want the engine strategy validation error", err)
	}
	if st.Version != initial.Version || st.Source != initial.Source || st.ActivePath != "" {
		t.Fatalf("invalid bundle changed active rules: %+v", st)
	}
	if len(applied) != 1 || applied[0] != initial.Version {
		t.Fatalf("applied versions = %v, want only %d", applied, initial.Version)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("invalid bundle left files in the store: %v, err = %v", entries, err)
	}
}

type rulesRoundTripper func(*http.Request) (*http.Response, error)

func (fn rulesRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return fn(r)
}

func TestRulesManagerRollbackWaitsForRefreshApply(t *testing.T) {
	t.Cleanup(func() {
		applyRuGuardRules(nil, nil)
		tgproxy.SetFrontingSNIs(nil)
	})
	t.Run("rollback overlaps apply", func(t *testing.T) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(rulesbundle.Bundle{
			SchemaVersion: rulesbundle.SchemaVersion,
			Version:       2,
			IssuedAt:      time.Now().UTC().Format(time.RFC3339),
			TTLSeconds:    3600,
			RuGuard:       rulesbundle.RuGuardRules{Services: []string{"ru-interleaved.example"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		sig := ed25519.Sign(priv, rulesbundle.Message(raw))
		store := rulesbundle.NewStore(t.TempDir(), hex.EncodeToString(pub))
		fetcher := rulesbundle.NewFetcher([]string{"https://rules.example"})
		fetcher.Validate = store.ValidateCandidate
		fetcher.Client.Transport = rulesRoundTripper(func(r *http.Request) (*http.Response, error) {
			body := raw
			if r.URL.Path == "/"+rulesbundle.SigFileName {
				body = sig
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body))}, nil
		})
		applying := make(chan struct{})
		resume := make(chan struct{})
		mgr := &rulesManager{store: store, fetcher: fetcher, onApply: func(b *rulesbundle.Bundle) {
			if b.Version == 2 {
				close(applying)
				<-resume
			}
			applyBundleToUI(b)
		}}
		mgr.loadInitial()

		refreshed := make(chan error, 1)
		go func() {
			_, err := mgr.Refresh(t.Context())
			refreshed <- err
		}()
		select {
		case <-applying:
		case err := <-refreshed:
			t.Fatalf("Refresh did not enter v2 apply: %v", err)
		}
		if mgr.mu.TryLock() {
			mgr.mu.Unlock()
			t.Error("refresh released the commit lock before v2 finished applying")
		}

		rolledBack := make(chan error, 1)
		rollingBack := make(chan struct{})
		go func() {
			close(rollingBack)
			_, err := mgr.Rollback()
			rolledBack <- err
		}()
		<-rollingBack
		close(resume)
		if err := <-refreshed; err != nil {
			t.Fatalf("Refresh: %v", err)
		}
		if err := <-rolledBack; err != nil {
			t.Fatalf("Rollback: %v", err)
		}
		if st := mgr.Status(); st.Version != 1 || st.RejectedVersion != 2 || st.ActivePath != "" {
			t.Errorf("final rules status = %+v, want embedded v1 with v2 rejected", st)
		}
		if isRussianDomain("app.ru-interleaved.example") {
			t.Error("rolled-back v2 rule was applied after rollback")
		}
	})
}
