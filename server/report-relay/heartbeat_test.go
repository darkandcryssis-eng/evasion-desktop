package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHeartbeatIntake(t *testing.T) {
	r, _, h := testRelay(t)
	r.trustXFF = true
	r.heartbeatLimit.perIP = 1
	now := time.Unix(1800000000, 0)
	r.now = func() time.Time { return now }
	const id = "0123456789abcdef0123456789abcdef"
	send := func(ip, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/heartbeat", strings.NewReader(body))
		req.RemoteAddr = "127.0.0.1:5000"
		req.Header.Set("X-Real-IP", ip)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	valid := fmt.Sprintf(`{"install_id":%q,"version":"0.1.2","os":"windows"}`, id)
	for i, tc := range []struct {
		body string
		want int
	}{
		{`{"install_id":"bad","version":"dev","os":"windows"}`, http.StatusBadRequest},
		{strings.Replace(valid, "windows", "invalid", 1), http.StatusBadRequest},
		{strings.Replace(valid, "0.1.2", "invalid", 1), http.StatusBadRequest},
		{strings.TrimSuffix(valid, "}") + `,"telegram_id":"123"}`, http.StatusBadRequest},
		{valid + `{}`, http.StatusBadRequest},
		{strings.Repeat(" ", 513), http.StatusRequestEntityTooLarge},
	} {
		if w := send(fmt.Sprintf("192.0.2.%d", i+1), tc.body); w.Code != tc.want {
			t.Errorf("case %d: got %d, want %d: %s", i, w.Code, tc.want, w.Body)
		}
	}
	if w := send("192.0.2.100", valid); w.Code != http.StatusNoContent {
		t.Fatalf("intake: %d %s", w.Code, w.Body)
	}
	if w := send("192.0.2.100", valid); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("rate limit: %d %v", w.Code, w.Header())
	}
	now = now.Add(time.Second)
	if w := send("192.0.2.101", strings.Replace(valid, "0.1.2", "0.1.3", 1)); w.Code != http.StatusNoContent {
		t.Fatalf("independent IP: %d %s", w.Code, w.Body)
	}
	var stored []byte
	var lastSeen int64
	var version, os string
	err := r.db.QueryRow(`SELECT install_hash, last_seen, version, os FROM heartbeats`).Scan(&stored, &lastSeen, &version, &os)
	hash := sha256.Sum256([]byte(id))
	if err != nil || !bytes.Equal(stored, hash[:]) || lastSeen != now.Unix() || version != "0.1.3" || os != "windows" {
		t.Fatalf("unexpected persisted heartbeat: %x %d %s %s (%v)", stored, lastSeen, version, os, err)
	}
	if counts, err := r.heartbeatCounts(context.Background(), now); err != nil || counts != (activityCounts{1, 1, 1}) {
		t.Fatalf("repeat was not deduplicated: %+v, %v", counts, err)
	}
}

func TestHeartbeatWindowsAndAdmin(t *testing.T) {
	r, _, h := testRelay(t)
	r.publicURL, r.owner = "https://reports.example.com", 42
	now := time.Unix(1800000000, 0)
	r.now = func() time.Time { return now }
	ctx := context.Background()
	for i, age := range []time.Duration{
		0, 10 * time.Minute, 10*time.Minute + time.Second,
		24 * time.Hour, 24*time.Hour + time.Second,
		7 * 24 * time.Hour, 7*24*time.Hour + time.Second,
		heartbeatRetention, heartbeatRetention + time.Second,
	} {
		if _, err := r.db.Exec(`INSERT INTO heartbeats (install_hash, last_seen, version, os) VALUES (?, ?, 'dev', 'windows')`,
			[]byte{byte(i)}, now.Add(-age).Unix()); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.purge(ctx, now); err != nil {
		t.Fatal(err)
	}
	var retained int
	if err := r.db.QueryRow(`SELECT COUNT(*) FROM heartbeats`).Scan(&retained); err != nil || retained != 8 {
		t.Fatalf("retained %d, want 8: %v", retained, err)
	}
	if got, err := r.heartbeatCounts(ctx, now); err != nil || got != (activityCounts{2, 4, 6}) {
		t.Fatalf("counts = %+v, %v", got, err)
	}
	public := request(h, http.MethodGet, "/admin", "", nil)
	if public.Code != http.StatusOK || strings.Contains(public.Body.String(), "Онлайн сейчас") {
		t.Fatalf("unexpected unauthenticated admin response: %d %s", public.Code, public.Body)
	}
	session, err := randomToken()
	if err != nil {
		t.Fatal(err)
	}
	r.admin.sessions = map[string]time.Time{tokenHash(session): now.Add(time.Hour)}
	panel := request(h, http.MethodGet, "/admin", "", map[string]string{"Cookie": adminCookie + "=" + session})
	if panel.Code != http.StatusOK || !strings.Contains(panel.Body.String(), "Онлайн сейчас:</strong> 2 · <strong>За день:</strong> 4 · <strong>За неделю:</strong> 6") {
		t.Fatalf("unexpected owner admin response: %d %s", panel.Code, panel.Body)
	}
}
