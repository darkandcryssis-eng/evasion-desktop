package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSQLiteRetentionAndLegacyMigration(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	old, _ := json.Marshal(map[string]entry{"legacy": {Count: 12, LastSeen: now}})
	if err := os.WriteFile(filepath.Join(dir, "state.json"), old, 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := newRelay(nil, nil, dir, true)
	if err != nil {
		t.Fatal(err)
	}
	r.now = func() time.Time { return now }
	r.geo = func(ip net.IP) location {
		switch ip.String() {
		case "203.0.113.7":
			return location{111, "ISP 1", "Казань", "RU"}
		case "203.0.113.8":
			return location{222, "ISP 2", "Казань", "RU"}
		default:
			t.Fatalf("untrusted X-Real-IP or missing proxy address: %s", ip)
			return location{}
		}
	}
	h := r.routes()
	report := reportWithLogs("bypass_broken", "Не работает дольше 8 мин: Instagram", "aaaaaaaaaaaaaaaa")
	report = strings.Replace(report, `"report":{"enginePhase":"running","schema":1}`, `"report":{"nested":[{"ip":"203.0.113.7"}]}`, 1)
	for _, tc := range []struct{ remote, header, body string }{
		{"203.0.113.7:5555", "10.0.0.99", report},
		{"127.0.0.1:5555", "203.0.113.8", report},
		{"203.0.113.7:5555", "", strings.Replace(report, "Instagram", "Telegram", 1)},
	} {
		req := httptest.NewRequest(http.MethodPost, "/v1/report", strings.NewReader(tc.body))
		req.RemoteAddr = tc.remote
		req.Header.Set("X-Real-IP", tc.header)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 202 {
			t.Fatalf("report: %d %s", w.Code, w.Body)
		}
	}
	if err := r.db.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = newRelay(nil, nil, dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer r.db.Close()
	ctx := context.Background()
	legacy, err := r.group(ctx, "legacy")
	if err != nil || legacy == nil || legacy.Count != 12 {
		t.Fatalf("migration: %+v %v", legacy, err)
	}
	var fps int
	if err := r.db.QueryRow("SELECT count(DISTINCT fingerprint) FROM reports").Scan(&fps); err != nil || fps != 3 {
		t.Fatalf("fingerprint by ISP/service: %d %v", fps, err)
	}
	var data []byte
	var isp, city, country string
	if err := r.db.QueryRow("SELECT payload, isp, city, country FROM reports WHERE id=1").Scan(&data, &isp, &city, &country); err != nil {
		t.Fatal(err)
	}
	rep, err := unpackReport(data)
	if err != nil || !bytes.HasPrefix(data, []byte{0x1f, 0x8b}) || !strings.Contains(rep.Logs, "tls handshake timeout") ||
		!bytes.Contains(rep.Report, []byte(`\u003cip\u003e`)) || bytes.Contains(rep.Report, []byte("203.0.113.7")) ||
		isp != "ISP 1" || city != "Казань" || country != "RU" {
		t.Fatalf("stored record: %s %s %s %+v, %v", isp, city, country, rep, err)
	}
	for _, days := range []int{89, 91} {
		if err := r.purge(ctx, now.AddDate(0, 0, days)); err != nil {
			t.Fatal(err)
		}
		var count int
		want := 3
		if days > 90 {
			want = 0
		}
		if err := r.db.QueryRow("SELECT count(*) FROM reports").Scan(&count); err != nil || count != want {
			t.Fatalf("day %d: reports=%d error=%v", days, count, err)
		}
	}
}
