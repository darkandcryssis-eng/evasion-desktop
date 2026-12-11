package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

type fakeTelegram struct {
	mu       sync.Mutex
	messages []string
	docs     []fakeDoc
	fail     bool
}

type fakeDoc struct{ caption, name, body string }

func newFakeTelegram(t *testing.T) (*fakeTelegram, *telegram) {
	f := &fakeTelegram{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.fail {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"ok":false,"description":"boom"}`))
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/bottok/getChat"):
			_, _ = w.Write([]byte(`{"ok":true,"result":{"id":42,"type":"private"}}`))
			return
		case strings.HasSuffix(r.URL.Path, "/bottok/sendMessage"):
			var in struct{ Text, ChatID string }
			b, _ := io.ReadAll(r.Body)
			var raw map[string]any
			_ = json.Unmarshal(b, &raw)
			in.Text, _ = raw["text"].(string)
			if raw["chat_id"] != "42" {
				t.Errorf("chat_id = %v", raw["chat_id"])
			}
			f.messages = append(f.messages, in.Text)
		case strings.HasSuffix(r.URL.Path, "/bottok/sendDocument"):
			_, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
			mr := multipart.NewReader(r.Body, params["boundary"])
			var d fakeDoc
			for {
				p, err := mr.NextPart()
				if err != nil {
					break
				}
				v, _ := io.ReadAll(p)
				switch p.FormName() {
				case "caption":
					d.caption = string(v)
				case "document":
					d.name, d.body = p.FileName(), string(v)
				}
			}
			f.docs = append(f.docs, d)
		default:
			t.Errorf("unexpected %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":123,"chat":{"id":42}}}`))
	}))
	t.Cleanup(srv.Close)
	return f, &telegram{base: srv.URL, token: "tok", chat: "42", client: srv.Client()}
}

func reportWithLogs(kind, summary, install string) string {
	b, _ := json.Marshal(map[string]any{
		"schema": 1, "kind": kind, "at": "2026-11-28T10:00:00Z", "version": "1.4.120", "build": "0123456789ab",
		"platform": "windows/amd64", "install": install, "summary": summary,
		"logs":   "10:00:01 WARN discord gateway: tls handshake timeout to 162.159.135.232:443\n10:00:02 INFO стратегия по группе группа=discord_gateway",
		"report": map[string]any{"schema": 1, "enginePhase": "running"},
	})
	return string(b)
}

func TestTelegramOnlyDelivery(t *testing.T) {
	ft, tg := newFakeTelegram(t)
	r, err := newRelay(nil, tg, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.db.Close()
	now := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return now }
	h := r.routes()

	if w := post(h, reportWithLogs("bypass_broken", "Не работает дольше 8 мин: Discord · API", "aaaaaaaaaaaaaaaa")); w.Code != http.StatusAccepted {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	if len(ft.docs) != 1 || len(ft.messages) != 0 {
		t.Fatalf("docs=%d messages=%d", len(ft.docs), len(ft.messages))
	}
	d := ft.docs[0]
	if !strings.HasPrefix(d.name, "evasion-bypass_broken-") || !strings.Contains(d.caption, "Обход не помогает") || !strings.Contains(d.caption, "#bypass_broken") {
		t.Fatalf("caption/name: %q %q", d.name, d.caption)
	}
	if !strings.Contains(d.body, "tls handshake timeout") || !strings.Contains(d.body, "discord_gateway") || strings.Contains(d.body, "162.159") {
		t.Fatalf("file body: %s", d.body)
	}

	// Тот же человек снова в течение часа — только счётчик, без сообщения.
	now = now.Add(10 * time.Minute)
	post(h, reportWithLogs("bypass_broken", "Не работает дольше 8 мин: Discord · API", "aaaaaaaaaaaaaaaa"))
	if len(ft.docs) != 1 || len(ft.messages) != 0 {
		t.Fatalf("same install within hour: docs=%d messages=%d", len(ft.docs), len(ft.messages))
	}
	// Другой человек с той же ошибкой — его файл, а не «повторилась».
	post(h, reportWithLogs("bypass_broken", "Не работает дольше 8 мин: Discord · API", "bbbbbbbbbbbbbbbb"))
	if len(ft.docs) != 2 || len(ft.messages) != 0 {
		t.Fatalf("new install: docs=%d messages=%d", len(ft.docs), len(ft.messages))
	}
	d = ft.docs[1]
	if d.name == ft.docs[0].name || !strings.Contains(d.caption, "bbbbbbbbbbbbbbbb") || !strings.Contains(d.caption, "установок: 2") {
		t.Fatalf("new install doc: %q %q", d.name, d.caption)
	}
	// Через час повтор с известной установки не отправляет сообщение сразу.
	now = now.Add(time.Hour)
	post(h, reportWithLogs("bypass_broken", "Не работает дольше 8 мин: Discord · API", "aaaaaaaaaaaaaaaa"))
	if len(ft.docs) != 2 || len(ft.messages) != 0 {
		t.Fatalf("hourly duplicate: docs=%d %v", len(ft.docs), ft.messages)
	}
	// Файлов от новых установок — не больше tgFilesPerDay в день.
	for i := 0; i < tgFilesPerDay+5; i++ {
		now = now.Add(5 * time.Minute)
		if w := post(h, reportWithLogs("bypass_broken", "Не работает дольше 8 мин: Discord · API", fmt.Sprintf("%016x", 0x1000+i))); w.Code != http.StatusAccepted {
			t.Fatalf("daily cap report: %d %s", w.Code, w.Body)
		}
	}
	if len(ft.docs) != 2+tgFilesPerDay-1 {
		t.Fatalf("daily cap: docs=%d", len(ft.docs))
	}
	for i := 0; i < 2; i++ {
		if err := r.sendDigests(context.Background(), now.Add(24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if len(ft.messages) != 1 || !strings.Contains(ft.messages[0], "Сводка повторов за 2026-11-28") || !strings.Contains(ft.messages[0], "×8 · установок: 7") {
		t.Fatalf("daily digest: %v", ft.messages)
	}
}

func TestManualReportsAreNeverMerged(t *testing.T) {
	ft, tg := newFakeTelegram(t)
	r, err := newRelay(nil, tg, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.db.Close()
	now := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return now }
	h := r.routes()
	manual := func(install, at string) string {
		b, _ := json.Marshal(map[string]any{"schema": 1, "kind": "manual", "at": at, "version": "0.1.38",
			"platform": "windows/amd64", "install": install, "summary": "Отчёт отправлен из приложения", "logs": "10:00:01 INFO engine started"})
		return string(b)
	}

	// Два человека — два файла, а не «повторилась».
	for _, in := range []string{"aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb"} {
		if w := post(h, manual(in, "2026-11-28T10:00:00Z")); w.Code != http.StatusAccepted {
			t.Fatalf("status %d: %s", w.Code, w.Body)
		}
	}
	if len(ft.docs) != 2 || len(ft.messages) != 0 {
		t.Fatalf("docs=%d messages=%d", len(ft.docs), len(ft.messages))
	}
	if ft.docs[0].name == ft.docs[1].name || !strings.HasPrefix(ft.docs[1].name, "evasion-manual-") {
		t.Fatalf("names: %q %q", ft.docs[0].name, ft.docs[1].name)
	}
	// Тот же человек сразу ещё раз — отказ без файла (двойное нажатие).
	if w := post(h, manual("aaaaaaaaaaaaaaaa", "2026-11-28T10:00:20Z")); w.Code != http.StatusTooManyRequests || len(ft.docs) != 2 {
		t.Fatalf("double send: status %d docs %d", w.Code, len(ft.docs))
	}
	// Через минуту — снова целиком.
	now = now.Add(2 * time.Minute)
	if w := post(h, manual("aaaaaaaaaaaaaaaa", "2026-11-28T10:02:00Z")); w.Code != http.StatusAccepted || len(ft.docs) != 3 {
		t.Fatalf("later send: status %d docs %d", w.Code, len(ft.docs))
	}
	var groups, reports int
	if err := r.db.QueryRow("SELECT (SELECT count(*) FROM report_groups), (SELECT count(*) FROM reports)").Scan(&groups, &reports); err != nil || groups != 0 || reports != 3 {
		t.Fatalf("manual reports must remain distinct: groups=%d reports=%d error=%v", groups, reports, err)
	}
}

func TestTelegramFailureAsksClientToRetry(t *testing.T) {
	ft, tg := newFakeTelegram(t)
	r, _ := newRelay(nil, tg, t.TempDir(), false)
	defer r.db.Close()
	h := r.routes()
	ft.fail = true
	if w := post(h, reportWithLogs("engine_gave_up", "движок падает", "aaaaaaaaaaaaaaaa")); w.Code != http.StatusBadGateway {
		t.Fatalf("status %d", w.Code)
	}
	ft.fail = false
	if w := post(h, reportWithLogs("engine_gave_up", "движок падает", "aaaaaaaaaaaaaaaa")); w.Code != http.StatusAccepted || len(ft.docs) != 1 {
		t.Fatalf("retry: status %d docs %d", w.Code, len(ft.docs))
	}
}

func TestUnknownKindAndHugeLogsRejected(t *testing.T) {
	_, tg := newFakeTelegram(t)
	r, _ := newRelay(nil, tg, t.TempDir(), false)
	defer r.db.Close()
	h := r.routes()
	if w := post(h, reportWithLogs("rm_rf", "x", "aaaaaaaaaaaaaaaa")); w.Code != http.StatusBadRequest {
		t.Fatalf("kind: %d", w.Code)
	}
	big, _ := json.Marshal(map[string]any{"schema": 1, "kind": "manual", "version": "1.4.120", "platform": "windows/amd64", "install": "aaaaaaaaaaaaaaaa", "logs": strings.Repeat("x", maxLogs+1)})
	if w := post(h, string(big)); w.Code != http.StatusBadRequest {
		t.Fatalf("logs: %d", w.Code)
	}
}

func TestDiagnosticLimitsAtIntakeAndDelivery(t *testing.T) {
	for name, diagnostic := range map[string]string{
		"depth": `{"data":` + strings.Repeat("[", maxDiagnosticDepth) + "0" + strings.Repeat("]", maxDiagnosticDepth) + "}",
		"nodes": `{"data":[` + strings.Repeat("0,", maxDiagnosticNodes) + "0]}",
		"bytes": `{"data":"` + strings.Repeat("x", maxDetails) + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			r, err := newRelay(nil, nil, t.TempDir(), false)
			if err != nil {
				t.Fatal(err)
			}
			defer r.db.Close()
			var rep Report
			if err := json.Unmarshal([]byte(report("manual", "example", "aaaaaaaaaaaaaaaa")), &rep); err != nil {
				t.Fatal(err)
			}
			rep.Report = json.RawMessage(diagnostic)
			body, err := json.Marshal(rep)
			if err != nil {
				t.Fatal(err)
			}
			if w := post(r.routes(), string(body)); w.Code != http.StatusBadRequest {
				t.Fatalf("intake = %d: %s", w.Code, w.Body)
			}
			var old bytes.Buffer
			withGzip := gzip.NewWriter(&old)
			_, _ = withGzip.Write(body)
			if err := withGzip.Close(); err != nil {
				t.Fatal(err)
			}
			decoded, err := unpackReport(old.Bytes())
			if err != nil || decoded.Summary != rep.Summary || len(decoded.Report) != 0 {
				t.Fatalf("old row: summary=%q diagnostic bytes=%d err=%v", decoded.Summary, len(decoded.Report), err)
			}
			for _, output := range []string{string(reportFile(&rep, "test")), issueBody(&rep, "test", 0)} {
				if strings.Contains(output, "Диагностика") {
					t.Fatal("over-limit diagnostic was rendered")
				}
			}
		})
	}

	rep := Report{Kind: "manual", Report: json.RawMessage(`{"data":"` + strings.Repeat("ё", 40000) + `"}`)}
	if issue := issueBody(&rep, "test", 0); !utf8.ValidString(issue) || len(issue) > bodyLimit {
		t.Fatalf("truncated issue: UTF-8=%v bytes=%d", utf8.ValidString(issue), len(issue))
	}
	if output := string(reportFile(&rep, "test")); !strings.Contains(output, string(rep.Report)) {
		t.Fatal("within-budget diagnostic missing")
	}
}
