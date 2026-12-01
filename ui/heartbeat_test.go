package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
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
