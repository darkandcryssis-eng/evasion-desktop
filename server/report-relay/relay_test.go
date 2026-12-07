package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeGitHub хранит задачи и комментарии в памяти.
type fakeGitHub struct {
	mu       sync.Mutex
	issues   map[int]*fakeIssue
	next     int
	comments map[int][]string
	auth     string
	fail     bool
}

type fakeIssue struct {
	Title, Body, State string
	Labels             []string
}

func newFakeGitHub(t *testing.T) (*fakeGitHub, *httptest.Server) {
	f := &fakeGitHub{issues: map[int]*fakeIssue{}, next: 1, comments: map[int][]string{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.auth = r.Header.Get("Authorization")
		if f.fail {
			http.Error(w, "boom", http.StatusBadGateway)
			return
		}
		body, _ := io.ReadAll(r.Body)
		p := strings.TrimPrefix(r.URL.Path, "/repos/me/logs")
		var n int
		switch {
		case strings.HasPrefix(p, "/labels"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPost && p == "/issues":
			var in struct {
				Title, Body string
				Labels      []string
			}
			_ = json.Unmarshal(body, &in)
			n = f.next
			f.next++
			f.issues[n] = &fakeIssue{Title: in.Title, Body: in.Body, State: "open", Labels: in.Labels}
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"number":%d,"state":"open","html_url":"https://gh/%d"}`, n, n)
		case r.Method == http.MethodGet && sscan(p, "/issues/%d", &n):
			is, ok := f.issues[n]
			if !ok {
				http.Error(w, `{}`, http.StatusNotFound)
				return
			}
			fmt.Fprintf(w, `{"number":%d,"state":%q}`, n, is.State)
		case r.Method == http.MethodPost && sscan(p, "/issues/%d/comments", &n):
			var in struct{ Body string }
			_ = json.Unmarshal(body, &in)
			f.comments[n] = append(f.comments[n], in.Body)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{}`))
		default:
			http.Error(w, "unexpected "+r.Method+" "+p, http.StatusTeapot)
		}
	}))
	t.Cleanup(srv.Close)
	return f, srv
}

func sscan(s, format string, n *int) bool {
	var tail string
	c, _ := fmt.Sscanf(s+" end", format+" %s", n, &tail)
	return c == 2 && tail == "end"
}

func testRelay(t *testing.T) (*relay, *fakeGitHub, http.Handler) {
	f, srv := newFakeGitHub(t)
	gh := &github{base: srv.URL, repo: "me/logs", token: "secret", client: srv.Client()}
	r, err := newRelay(gh, nil, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.db.Close() })
	return r, f, r.routes()
}

const crashStack = `panic: runtime error: index out of range [5] with length 3

goroutine 42 [running]:
github.com/fitting-1c/evasion/internal/proxy.(*Server).handle(0xc000123456, {0x7ff6, 0xc0001})
	github.com/fitting-1c/evasion/internal/proxy/handle.go:88 +0x1a5
created by github.com/fitting-1c/evasion/internal/proxy.(*Server).Serve in goroutine 1
	C:/Users/Ivan/go/src/evasion/internal/proxy/server.go:40 +0x5d`

func post(h http.Handler, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/v1/report", strings.NewReader(body))
	req.RemoteAddr = "203.0.113.7:5555"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func report(kind, summary, install string) string {
	b, _ := json.Marshal(map[string]any{
		"schema": 1, "kind": kind, "at": "2026-11-28T10:00:00Z", "version": "1.4.120", "build": "0123456789ab",
		"platform": "windows/amd64", "install": install, "summary": summary, "stack": crashStack,
		"report": map[string]any{"schema": 1, "enginePhase": "failed"},
	})
	return string(b)
}

func TestNewErrorCreatesIssueAndRepeatComments(t *testing.T) {
	_, f, h := testRelay(t)
	if w := post(h, report("engine_crash", "движок упал на 10.0.0.5:443", "aaaaaaaaaaaaaaaa")); w.Code != http.StatusAccepted {
		t.Fatalf("первый отчёт: %d %s", w.Code, w.Body)
	}
	if f.auth != "Bearer secret" {
		t.Fatalf("токен не передан: %q", f.auth)
	}
	if len(f.issues) != 1 {
		t.Fatalf("ожидалась одна задача, есть %d", len(f.issues))
	}
	is := f.issues[1]
	for _, leak := range []string{"10.0.0.5", "Ivan", "0xc000123456"} {
		if strings.Contains(is.Body, leak) || strings.Contains(is.Title, leak) {
			t.Fatalf("в задачу попало %q:\n%s", leak, is.Body)
		}
	}
	if !strings.Contains(is.Body, "proxy.(*Server).handle(...)") || !strings.Contains(is.Body, "evasion/internal/proxy/server.go:40") {
		t.Fatalf("стек потерян:\n%s", is.Body)
	}
	// Та же ошибка с другой машины и другим числом в тексте — комментарий, не новая задача.
	if w := post(h, report("engine_crash", "движок упал на 10.0.0.9:443", "bbbbbbbbbbbbbbbb")); w.Code != http.StatusAccepted {
		t.Fatalf("повтор: %d %s", w.Code, w.Body)
	}
	if len(f.issues) != 1 || len(f.comments[1]) != 1 || !strings.Contains(f.comments[1][0], "установок: 2") {
		t.Fatalf("повтор должен стать комментарием: issues=%d comments=%v", len(f.issues), f.comments)
	}
}

func TestGitHubOnlySeparatesDifferentCrashes(t *testing.T) {
	_, f, h := testRelay(t)
	body := report("engine_crash", "crash", "aaaaaaaaaaaaaaaa")
	different := strings.Replace(body, "index out of range", "nil pointer dereference", 1)
	different = strings.Replace(different, "aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb", 1)
	for _, payload := range []string{body, different} {
		if w := post(h, payload); w.Code != http.StatusAccepted {
			t.Fatalf("report: %d %s", w.Code, w.Body)
		}
	}
	if len(f.issues) != 2 {
		t.Fatalf("different crashes produced %d issues; want 2", len(f.issues))
	}
}

func TestClosedIssueGetsNewOne(t *testing.T) {
	_, f, h := testRelay(t)
	post(h, report("app_crash", "", "aaaaaaaaaaaaaaaa"))
	f.issues[1].State = "closed"
	post(h, report("app_crash", "", "aaaaaaaaaaaaaaaa"))
	if len(f.issues) != 2 || !strings.Contains(f.issues[2].Body, "#1") {
		t.Fatalf("после закрытия нужна новая задача со ссылкой: %+v", f.issues)
	}
}

func TestRejectsBadReports(t *testing.T) {
	_, f, h := testRelay(t)
	for name, body := range map[string]string{
		"не json":    "{",
		"чужой kind": strings.Replace(report("engine_crash", "", "aaaaaaaaaaaaaaaa"), "engine_crash", "rm -rf", 1),
		"плохой id":  report("engine_crash", "", "XYZ"),
		"схема":      strings.Replace(report("engine_crash", "", "aaaaaaaaaaaaaaaa"), `"schema":1,"stack"`, `"schema":2,"stack"`, 1),
	} {
		if w := post(h, body); w.Code != http.StatusBadRequest {
			t.Errorf("%s: ожидался 400, получено %d", name, w.Code)
		}
	}
	if w := post(h, `{"schema":1,"summary":"`+strings.Repeat("a", maxBody)+`"}`); w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized intake = %d, want 413", w.Code)
	}
	if len(f.issues) != 0 {
		t.Fatal("плохие отчёты не должны создавать задачи")
	}
}

func TestUpstreamFailureAsksClientToRetry(t *testing.T) {
	r, f, h := testRelay(t)
	f.fail = true
	if w := post(h, report("engine_crash", "", "aaaaaaaaaaaaaaaa")); w.Code != http.StatusBadGateway {
		t.Fatalf("ожидался 502, получено %d", w.Code)
	}
	var count int
	if err := r.db.QueryRow("SELECT count(*) FROM report_groups").Scan(&count); err != nil || count != 0 {
		t.Fatal("неудачная отправка не должна попадать в состояние")
	}
	if err := r.db.QueryRow("SELECT count(*) FROM reports").Scan(&count); err != nil || count != 1 {
		t.Fatalf("report should be stored even if delivery fails: %d %v", count, err)
	}
}

func TestRateLimit(t *testing.T) {
	l := newLimiter()
	now := time.Now()
	for i := 0; i < l.perIP; i++ {
		if !l.allow("1.1.1.1", now) {
			t.Fatalf("отклонён %d-й отчёт", i)
		}
	}
	if l.allow("1.1.1.1", now) {
		t.Fatal("лимит на адрес не сработал")
	}
	if !l.allow("2.2.2.2", now) {
		t.Fatal("другой адрес не должен страдать")
	}
	if !l.allow("1.1.1.1", now.Add(l.window)) {
		t.Fatal("окно не освободилось")
	}
}

func TestSignedIntakeCommitsBeforeDelivery(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var publishOnce sync.Once
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		publishOnce.Do(func() { close(started) })
		<-release
		_, _ = io.WriteString(w, `{"ok":true,"result":{"message_id":3,"chat":{"id":42}}}`)
	}))
	defer srv.Close()
	defer unblock()
	tg := &telegram{base: srv.URL, token: "fake", chat: "42", client: srv.Client()}
	r, err := newRelay(nil, tg, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.db.Close()
	now := time.Now()
	r.now = func() time.Time { return now }
	secret := "test-only-key"
	if _, err := r.db.Exec("INSERT INTO telegram_links VALUES (?, ?, ?, ?, ?, ?)",
		tokenHash(secret), secret, "aaaaaaaaaaaaaaaa", 42, "test", "test"); err != nil {
		t.Fatal(err)
	}
	h := r.routes()
	// Exhaust only the anonymous quota. The valid signature must still be accepted.
	r.limiter.global = 0
	body := report("manual", "delivery", "aaaaaaaaaaaaaaaa")
	if w := post(h, body); w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("anonymous quota: status=%d retry=%q", w.Code, w.Header().Get("Retry-After"))
	}
	auth := map[string]string{"X-Evasion-Signature": testSignature(secret, now, body)}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- request(h, "POST", "/v1/report", body, auth) }()
	select {
	case <-started:
	case w := <-done:
		t.Fatalf("delivery never started: %d %s", w.Code, w.Body)
	case <-time.After(5 * time.Second):
		t.Fatal("delivery never started")
	}
	var reports, signatures int
	if err := r.db.QueryRow("SELECT (SELECT count(*) FROM reports), (SELECT count(*) FROM signed_requests)").
		Scan(&reports, &signatures); err != nil || reports != 1 || signatures != 1 {
		t.Fatalf("before upstream returned: reports=%d signatures=%d err=%v", reports, signatures, err)
	}
	if w := request(h, "POST", "/v1/report", body, auth); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("in-flight replay: %d %s", w.Code, w.Body)
	}
	unblock()
	if w := <-done; w.Code != http.StatusAccepted {
		t.Fatalf("original report: %d %s", w.Code, w.Body)
	}
	if w := request(h, "POST", "/v1/report", body, auth); w.Code != http.StatusAccepted {
		t.Fatalf("completed replay: %d %s", w.Code, w.Body)
	}
}

func TestFailedSignedDeliveryRetriesSameSignatureAfterRestart(t *testing.T) {
	ft, tg := newFakeTelegram(t)
	dir := t.TempDir()
	now := time.Now()
	open := func() *relay {
		r, err := newRelay(nil, tg, dir, false)
		if err != nil {
			t.Fatal(err)
		}
		r.now = func() time.Time { return now }
		t.Cleanup(func() { _ = r.db.Close() })
		return r
	}
	r := open()
	secret := "test-only-retry-key"
	if _, err := r.db.Exec("INSERT INTO telegram_links VALUES (?, ?, ?, ?, ?, ?)",
		tokenHash(secret), secret, "aaaaaaaaaaaaaaaa", 42, "test", "test"); err != nil {
		t.Fatal(err)
	}
	body := report("manual", "delivery retry", "aaaaaaaaaaaaaaaa")
	auth := map[string]string{"X-Evasion-Signature": testSignature(secret, now, body)}
	send := func() *httptest.ResponseRecorder { return request(r.routes(), "POST", "/v1/report", body, auth) }
	ft.mu.Lock()
	ft.fail = true
	ft.mu.Unlock()
	for range 2 {
		if w := send(); w.Code != http.StatusBadGateway {
			t.Fatalf("failed attempt: %d %s", w.Code, w.Body)
		}
	}
	if err := r.db.Close(); err != nil {
		t.Fatal(err)
	}
	r = open()
	ft.mu.Lock()
	ft.fail = false
	ft.mu.Unlock()
	for range 2 {
		if w := send(); w.Code != http.StatusAccepted {
			t.Fatalf("successful retry/replay: %d %s", w.Code, w.Body)
		}
	}
	var reports, completed int
	if err := r.db.QueryRow("SELECT (SELECT count(*) FROM reports), (SELECT count(*) FROM signed_requests WHERE delivered=1)").
		Scan(&reports, &completed); err != nil || reports != 1 || completed != 1 || len(ft.docs) != 1 {
		t.Fatalf("reports=%d completed=%d deliveries=%d err=%v", reports, completed, len(ft.docs), err)
	}
}

func TestReportIntakeSlotsAreIndependent(t *testing.T) {
	_, tg := newFakeTelegram(t)
	r, err := newRelay(nil, tg, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.db.Close()
	now := time.Now()
	r.now = func() time.Time { return now }
	secret := "test-only-slot-key"
	if _, err := r.db.Exec("INSERT INTO telegram_links VALUES (?, ?, ?, ?, ?, ?)",
		tokenHash(secret), secret, "aaaaaaaaaaaaaaaa", 42, "test", "test"); err != nil {
		t.Fatal(err)
	}
	h := r.routes()
	signed := report("manual", "signed", "aaaaaaaaaaaaaaaa")
	anonymous := report("manual", "anonymous", "bbbbbbbbbbbbbbbb")
	auth := map[string]string{"X-Evasion-Signature": testSignature(secret, now, signed)}
	unknown := map[string]string{"X-Evasion-Signature": testSignature("unknown-key", now, signed)}
	for _, tc := range []struct {
		name                     string
		full                     chan struct{}
		blocked, allowed         string
		blockedAuth, allowedAuth map[string]string
	}{
		{"anonymous pool full", r.anonymousSlots, anonymous, signed, nil, auth},
		{"signed pool full", r.signedSlots, signed, anonymous, auth, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for range cap(tc.full) {
				tc.full <- struct{}{}
			}
			defer func() {
				for range cap(tc.full) {
					<-tc.full
				}
			}()
			if w := request(h, "POST", "/v1/report", tc.blocked, tc.blockedAuth); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
				t.Fatalf("full pool: %d %s", w.Code, w.Body)
			}
			if w := request(h, "POST", "/v1/report", tc.allowed, tc.allowedAuth); w.Code != http.StatusAccepted {
				t.Fatalf("other pool: %d %s", w.Code, w.Body)
			}
			want := http.StatusUnauthorized
			if tc.full == r.anonymousSlots {
				want = http.StatusTooManyRequests
			}
			if w := request(h, "POST", "/v1/report", signed, unknown); w.Code != want {
				t.Fatalf("unknown key: status=%d want=%d body=%s", w.Code, want, w.Body)
			}
		})
	}
}

func TestCheckOriginDefaultPorts(t *testing.T) {
	for _, tc := range []struct {
		configured, origin string
		want               int
	}{
		{"https://relay.example:443", "https://relay.example", http.StatusNoContent},
		{"https://relay.example", "https://relay.example:443", http.StatusNoContent},
		{"http://relay.example:80", "http://relay.example", http.StatusNoContent},
		{"http://relay.example", "http://relay.example:80", http.StatusNoContent},
		{"https://[::1]:443", "https://[::1]", http.StatusNoContent},
		{"https://relay.example:8443", "https://relay.example:8443", http.StatusNoContent},
		{"https://relay.example", "https://relay.example:8443", http.StatusForbidden},
		{"https://relay.example", "https://other.example:443", http.StatusForbidden},
		{"https://relay.example", "http://relay.example:80", http.StatusForbidden},
		{"https://relay.example", "https://relay.example/path", http.StatusForbidden},
		{"https://relay.example", "https://relay.example?", http.StatusForbidden},
		{"https://relay.example", "https://relay.example#", http.StatusForbidden},
		{"https://relay.example", "https://user@relay.example", http.StatusForbidden},
		{"https://relay.example", "null", http.StatusForbidden},
	} {
		t.Run(tc.configured+" "+tc.origin, func(t *testing.T) {
			r := &relay{publicURL: tc.configured}
			h := r.checkOrigin(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}, true)
			req := httptest.NewRequest("POST", "/admin/logout", nil)
			req.Header.Set("Origin", tc.origin)
			w := httptest.NewRecorder()
			h(w, req)
			if w.Code != tc.want {
				t.Fatalf("status=%d want=%d", w.Code, tc.want)
			}
		})
	}
}

func TestScrub(t *testing.T) {
	in := `dial tcp 162.159.135.232:443: lookup gateway.discord.gg on [2a01:e5c0:6574::1]:53 at https://x.y/z?k=1 by me@mail.ru in C:\Users\Ivan\AppData\x via router.home.lan.example.org token AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA main.go 12:30:45`
	out := scrub(in, 1000)
	for _, leak := range []string{"162.159", "2a01", "x.y", "mail.ru", "Ivan", "example.org", "AAAAAAAA"} {
		if strings.Contains(out, leak) {
			t.Fatalf("утечка %q в %q", leak, out)
		}
	}
	// Домены сервисов обхода остаются: без них журнал бесполезен.
	if !strings.Contains(out, "gateway.discord.gg") || !strings.Contains(out, "main.go") || !strings.Contains(out, "12:30:45") {
		t.Fatalf("вычищено лишнее: %q", out)
	}
	if allowedHost("evil-discord.com") || !allowedHost("cdn.discordapp.com") {
		t.Fatal("allowedHost: неверная граница домена")
	}
}

func TestScrubStackWindowsException(t *testing.T) {
	in := "Exception 0xc0000005 0x0 0x18 0x7ffb1c2d3e4f\nPC=0x7ffb1c2d3e4f\nsignal arrived during external code execution\n" +
		"main.trayCall(0xc000010000)\n\tC:/Users/Ivan/src/evasion/ui/tray_popup_windows.go:94 +0x7d fp=0xc00012fe80 sp=0xc00012fe10 pc=0x7ff6a1239abc\n" +
		"goroutine 1 gp=0xc000002380 m=nil [syscall]:\nrax     0x0\n"
	want := "Exception 0xc0000005 0x0 0x18 0x7ffb1c2d3e4f\nPC=0x7ffb1c2d3e4f\nsignal arrived during external code execution\nmain.trayCall(...)\n\tevasion/ui/tray_popup_windows.go:94\ngoroutine 1 gp=0xc000002380 m=nil [syscall]:"
	if got := scrubStack(in); got != want {
		t.Fatalf("стек:\n%s\nожидалось:\n%s", got, want)
	}
}

func TestScrubPathsWithSpacesAndIDN(t *testing.T) {
	in := `open C:\Users\Иван Петров\AppData\Roaming\Evasion\config.json: access denied; home /Users/Jane Doe/Library/x.log; site пример.рф and сайт.москва via xn--e1afmkfd.xn--p1ai mail иван@почта.рф`
	out := scrub(in, 1000)
	for _, leak := range []string{"Иван", "Петров", "AppData", "Jane", "Doe", "пример", "москва", "xn--", "почта"} {
		if strings.Contains(out, leak) {
			t.Fatalf("leak %q in %q", leak, out)
		}
	}
	for _, tail := range []string{`dir "C:\Users\Иван Петров"`, `dir C:\Users\Иван Петров`, `dir /home/Jane Doe`} {
		if got := scrub(tail, 1000); strings.Contains(got, "Петров") || strings.Contains(got, "Doe") {
			t.Fatalf("leak in user dir: %q", got)
		}
	}
	if !strings.Contains(out, "<path>: access denied") {
		t.Fatalf("error text after path lost: %q", out)
	}
	if got := scrub("Ошибка подключения к gateway.discord.gg", 1000); got != "Ошибка подключения к gateway.discord.gg" {
		t.Fatalf("plain Russian text changed: %q", got)
	}
}
