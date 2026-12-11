package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestAutoReporterFallbackAndEventIDIdempotency(t *testing.T) {
	var primaryHits, fallbackHits atomic.Int32
	var gotEventID string

	primary := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryHits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer primary.Close()

	fallback := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackHits.Add(1)
		var p autoReportPayload
		if err := json.NewDecoder(r.Body).Decode(&p); err == nil {
			gotEventID = p.EventID
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer fallback.Close()

	r := newAutoReporter(t.TempDir(), primary.URL+"/v1/report")
	r.fallbacks = []string{fallback.URL + "/v1/report"}
	r.client = fallback.Client()
	// Allow both test TLS servers by sharing transport's InsecureSkipVerify in test only.
	r.client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
	r.reserveClient = nil
	if err := r.setEnabled(true); err != nil {
		t.Fatal(err)
	}

	if _, err := r.enqueue(autoReportPayload{Kind: reportKindManual, Summary: "test fallback"}, false); err != nil {
		t.Fatal(err)
	}
	if err := r.flush(context.Background()); err != nil {
		t.Fatalf("flush via fallback: %v", err)
	}
	if primaryHits.Load() != 1 || fallbackHits.Load() != 1 {
		t.Fatalf("hits primary=%d fallback=%d want 1,1", primaryHits.Load(), fallbackHits.Load())
	}
	if len(gotEventID) != 32 {
		t.Fatalf("expected 32-hex EventID, got %q", gotEventID)
	}
}

func TestASNHintsStrictlyOptIn(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"hints": []ASNStrategyHint{{Strategy: "hostfakesplit", OK: 12, Fail: 1, Score: 0.9}},
		})
	}))
	defer srv.Close()

	r := newAutoReporter(t.TempDir(), srv.URL+"/v1/report")
	r.client = srv.Client()

	// Disabled by default -> ZERO network requests!
	if err := r.SubmitASNHint(context.Background(), "youtube", "hostfakesplit", true); err != nil {
		t.Fatal(err)
	}
	if hints, err := r.FetchASNHints(context.Background(), "youtube"); err != nil || len(hints) != 0 {
		t.Fatalf("expected nil hints when disabled, got %v err=%v", hints, err)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 requests when opt-in disabled, got %d", hits.Load())
	}

	// Enable consent -> submits and fetches hints cleanly
	if err := r.setEnabled(true); err != nil {
		t.Fatal(err)
	}
	if err := r.SubmitASNHint(context.Background(), "youtube", "hostfakesplit", true); err != nil {
		t.Fatal(err)
	}
	hints, err := r.FetchASNHints(context.Background(), "youtube")
	if err != nil || len(hints) != 1 || hints[0].Strategy != "hostfakesplit" {
		t.Fatalf("hints=%v err=%v", hints, err)
	}
}
