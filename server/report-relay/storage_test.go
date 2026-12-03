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

func TestReportClassifiesThreadsProxyProbe(t *testing.T) {
	report := Report{Kind: "bypass_broken", Summary: "Сбой дольше 8 мин: Instagram, Threads · фоновая проверка через прокси"}
	if got := report.service(); got != "Instagram, Threads" {
		t.Fatalf("service = %q", got)
	}
}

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

func TestReportBudgetPrunesOldestAndKeepsWALSettings(t *testing.T) {
	ctx := context.Background()
	r, err := newRelay(nil, nil, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.db.Close()
	r.db.SetMaxIdleConns(0)
	for key, want := range map[string]string{"journal_mode": "wal", "secure_delete": "1", "busy_timeout": "5000"} {
		var value string
		if err := r.db.QueryRow("PRAGMA " + key).Scan(&value); err != nil || value != want {
			t.Fatalf("PRAGMA %s=%q, want %q: %v", key, value, want, err)
		}
	}
	rep := &Report{Kind: "manual", Install: "aaaaaaaaaaaaaaaa"}
	now := time.Now()
	for i := range 4 {
		if _, err := r.persistReport(ctx, rep, "test", now.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := r.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var rowBytes int
	if err := tx.QueryRow("SELECT size_bytes FROM reports WHERE id=4").Scan(&rowBytes); err != nil {
		t.Fatal(err)
	}
	if err := pruneReportBudget(ctx, tx, 3, 2*rowBytes, 0); err != nil {
		t.Fatal(err)
	}
	var oldest, newest, rows, storageBytes int
	if err := tx.QueryRow("SELECT (SELECT min(id) FROM reports), (SELECT max(id) FROM reports), rows, bytes FROM report_budget").
		Scan(&oldest, &newest, &rows, &storageBytes); err != nil || oldest != 3 || newest != 4 || rows != 2 || storageBytes != 2*rowBytes {
		t.Fatalf("oldest=%d newest=%d rows=%d bytes=%d error=%v", oldest, newest, rows, storageBytes, err)
	}
	if err := pruneReportBudget(ctx, tx, 1, 2*rowBytes, 0); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow("SELECT rows FROM report_budget").Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("row cap rows=%d: %v", rows, err)
	}
}

func TestReportBudgetEvictsAnonymousBeforeSigned(t *testing.T) {
	r, err := newRelay(nil, nil, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.db.Close()
	ctx := context.Background()
	now := time.Now()
	for i, linkID := range []string{"signed", "", "signed", ""} {
		rep := &Report{Kind: "manual", Install: "aaaaaaaaaaaaaaaa", linkID: linkID}
		if _, err := r.persistReport(ctx, rep, "test", now.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := r.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var oldestAnonymousBytes int
	if err := tx.QueryRow("SELECT size_bytes FROM reports WHERE id=2").Scan(&oldestAnonymousBytes); err != nil {
		t.Fatal(err)
	}
	var totalBytes int
	if err := tx.QueryRow("SELECT bytes FROM report_budget").Scan(&totalBytes); err != nil {
		t.Fatal(err)
	}
	assertRemaining := func(want string) {
		t.Helper()
		var got string
		if err := tx.QueryRow("SELECT group_concat(id, ',') FROM (SELECT id FROM reports ORDER BY id)").Scan(&got); err != nil || got != want {
			t.Fatalf("remaining ids=%q want=%q err=%v", got, want, err)
		}
	}
	if err := pruneReportBudget(ctx, tx, 4, totalBytes-oldestAnonymousBytes, 0); err != nil {
		t.Fatal(err)
	}
	assertRemaining("1,3,4")
	if err := pruneReportBudget(ctx, tx, 2, totalBytes, 0); err != nil {
		t.Fatal(err)
	}
	assertRemaining("1,3")
	if err := pruneReportBudget(ctx, tx, 1, totalBytes, 0); err != nil {
		t.Fatal(err)
	}
	assertRemaining("3")
}

func TestReportBudgetKeepsCurrentAnonymousReport(t *testing.T) {
	r, err := newRelay(nil, nil, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.db.Close()
	ctx := context.Background()
	now := time.Now()
	signed := &Report{Kind: "manual", Install: "aaaaaaaaaaaaaaaa", linkID: "signed"}
	for i := range 2 {
		if _, err := r.persistReport(ctx, signed, "test", now.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	anonymous := &Report{Kind: "manual", Install: "bbbbbbbbbbbbbbbb"}
	id, err := r.persistReport(ctx, anonymous, "test", now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := r.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := pruneReportBudget(ctx, tx, 2, maxStoredBytes, id); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := r.finishReport(ctx, anonymous, id, "test", nil, true); err != nil {
		t.Fatal(err)
	}
	var oldest, rows int
	var digest bool
	if err := r.db.QueryRow(`SELECT min(id), count(*), EXISTS(SELECT 1 FROM reports WHERE id=? AND digest=1) FROM reports`, id).
		Scan(&oldest, &rows, &digest); err != nil || oldest != 2 || rows != 2 || !digest {
		t.Fatalf("oldest=%d rows=%d current in digest=%t err=%v", oldest, rows, digest, err)
	}
}

func BenchmarkPersistReport(b *testing.B) {
	for _, journal := range []string{"DELETE", "WAL"} {
		b.Run(journal, func(b *testing.B) {
			r, err := newRelay(nil, nil, b.TempDir(), false)
			if err != nil {
				b.Fatal(err)
			}
			defer r.db.Close()
			if _, err := r.db.Exec("PRAGMA journal_mode=" + journal); err != nil {
				b.Fatal(err)
			}
			rep := &Report{Kind: "manual", Install: "aaaaaaaaaaaaaaaa", Logs: strings.Repeat("INFO example message\n", 128)}
			now := time.Now()
			b.ResetTimer()
			for range b.N {
				if _, err := r.persistReport(context.Background(), rep, "benchmark", now); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
