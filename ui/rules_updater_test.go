package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/fitting-1c/evasion-ui/internal/rulesbundle"
	"github.com/fitting-1c/evasion-ui/internal/tgproxy"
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
