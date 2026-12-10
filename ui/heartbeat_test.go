package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

func TestHeartbeatLoop(t *testing.T) {
	type received struct {
		method, path, query, signature, authorization string
		body                                          map[string]string
	}
	hits := make(chan received, 8)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(req.Body).Decode(&body)
		select {
		case hits <- received{req.Method, req.URL.Path, req.URL.RawQuery, req.Header.Get("X-Evasion-Signature"), req.Header.Get("Authorization"), body}:
		default:
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	dir := t.TempDir()
	r := newAutoReporter(dir, srv.URL+"/v1/report?report-only=1")
	r.client = srv.Client()
	r.link.Token = "report-account-token"
	if err := r.setEnabled(true); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.heartbeatLoop(ctx, 20*time.Millisecond)
	}()
	next := func() received {
		t.Helper()
		select {
		case hit := <-hits:
			return hit
		case <-time.After(3 * time.Second):
			t.Fatal("heartbeat not received")
			return received{}
		}
	}
	first, repeat := next(), next()
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("heartbeat loop did not stop")
	}
	id := first.body["install_id"]
	if raw, err := hex.DecodeString(id); err != nil || len(raw) != 16 || id == r.settings.Install {
		t.Fatalf("not a separate anonymous heartbeat ID: %q", id)
	}
	if id != repeat.body["install_id"] {
		t.Fatalf("repeated heartbeat changed installation ID: %v", repeat)
	}
	if persisted, err := heartbeatInstallID(dir); err != nil || persisted != id {
		t.Fatalf("ID not persisted: %q, %v", persisted, err)
	}
	if first.method != http.MethodPost || first.path != "/v1/heartbeat" || first.query != "" || first.signature != "" || first.authorization != "" ||
		len(first.body) != 3 || first.body["version"] != reportVersion(appVersion) || first.body["os"] != runtime.GOOS {
		t.Fatalf("unexpected heartbeat: %+v", first)
	}
}

func TestHeartbeatRequiresCurrentConsent(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	dir := t.TempDir()
	r := newAutoReporter(dir, srv.URL+"/v1/report")
	var id string
	send := func() { r.sendHeartbeat(t.Context(), srv.Client(), srv.URL+"/v1/heartbeat", &id) }
	send()
	if _, err := os.Stat(filepath.Join(dir, "heartbeat-id")); !os.IsNotExist(err) {
		t.Fatalf("heartbeat ID created without consent: %v", err)
	}
	if err := r.setEnabled(true); err != nil {
		t.Fatal(err)
	}
	send()
	if err := r.setEnabled(false); err != nil {
		t.Fatal(err)
	}
	send()
	if hits.Load() != 1 || id == "" {
		t.Fatalf("after opt-in then revocation: %d requests, ID present = %t", hits.Load(), id != "")
	}
}
