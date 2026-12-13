package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func request(h http.Handler, method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func botMessage(t *testing.T, person, text string, replyID int) telegramUpdate {
	t.Helper()
	var update telegramUpdate
	body := fmt.Sprintf(`{"message":{"chat":{"id":%s,"type":"private"},"from":{"id":%s,"first_name":"Alice","username":"alice"},"text":%q,"reply_to_message":{"message_id":%d}}}`, person, person, text, replyID)
	if err := json.Unmarshal([]byte(body), &update); err != nil {
		t.Fatal(err)
	}
	return update
}

func testSignature(secret string, now time.Time, body string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "%d\n%s", now.Unix(), body)
	return fmt.Sprintf("%x:%d:%x", sha256.Sum256([]byte(secret)), now.Unix(), mac.Sum(nil))
}

func TestTelegramLinkAndSignedReports(t *testing.T) {
	ft, tg := newFakeTelegram(t)
	r, err := newRelay(nil, tg, t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer r.db.Close()
	if err := r.configureTelegram("ReportTestBot", "42", "https://reports.example.com"); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return now }
	r.geo = func(ip net.IP) location {
		if ip.String() == "203.0.113.15" {
			return location{123, "Test ISP", "Казань", "RU"}
		}
		return location{}
	}
	h := r.routes()
	start := request(h, "POST", "/v1/telegram/start", `{"install":"aaaaaaaaaaaaaaaa"}`, nil)
	var flow struct{ URL, Claim string }
	if start.Code != 201 || json.Unmarshal(start.Body.Bytes(), &flow) != nil {
		t.Fatalf("start: %d %s", start.Code, start.Body)
	}
	link, err := url.Parse(flow.URL)
	if err != nil || link.Host != "t.me" {
		t.Fatalf("link: %q %v", flow.URL, err)
	}
	code := link.Query().Get("start")
	claim := func(token string) *httptest.ResponseRecorder {
		return request(h, "POST", "/v1/telegram/claim", "", map[string]string{"Authorization": "Bearer " + token})
	}
	if claim(code).Code != 404 || claim(flow.Claim).Code != 202 {
		t.Fatal("deep-link code must not be able to claim the token")
	}
	if err := r.handleTelegram(context.Background(), botMessage(t, "42", "/start "+code, 0)); err != nil {
		t.Fatal(err)
	}
	w := claim(flow.Claim)
	var linked struct{ Token, Name string }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &linked) != nil || linked.Token == "" || linked.Name != "@alice" {
		t.Fatalf("claim: %d %s", w.Code, w.Body)
	}
	if w := claim(flow.Claim); w.Code != 404 {
		t.Fatalf("claim reused: %d", w.Code)
	}
	body := reportWithLogs("bypass_broken", "Не работает дольше 8 мин: Instagram", "aaaaaaaaaaaaaaaa")
	send := func(payload, auth string) int {
		req := httptest.NewRequest(http.MethodPost, "/v1/report", strings.NewReader(payload))
		req.RemoteAddr = "127.0.0.1:5050"
		req.Header.Set("X-Real-IP", "203.0.113.15")
		req.Header.Set("X-Evasion-Signature", auth)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}
	auth := testSignature(linked.Token, now, body)
	otherInstall := strings.Replace(body, "aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb", 1)
	if send(body+" ", auth) != 401 || send(body, testSignature(linked.Token, now.Add(-6*time.Minute), body)) != 401 ||
		send(otherInstall, testSignature(linked.Token, now, otherInstall)) != 401 {
		t.Fatal("tampered, expired or other-install signature was accepted")
	}
	if send(body, auth) != 202 || send(body, auth) != 202 || len(ft.docs) != 1 ||
		!strings.Contains(ft.docs[0].caption, "@alice · Test ISP (AS123) · Казань · v") {
		t.Fatalf("signed report or duplicate: docs=%v", ft.docs)
	}
	result, err := r.db.Exec("UPDATE reports SET message_chat_id=99 WHERE message_chat_id=42 AND message_id=123")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("stored delivery location: %d %v", n, err)
	}
	messageCount := len(ft.messages)
	if err := r.handleTelegram(context.Background(), botMessage(t, "42", "Неверный чат", 123)); err != nil || len(ft.messages) != messageCount {
		t.Fatalf("reply crossed chat boundary: %v %v", ft.messages, err)
	}
	if _, err := r.db.Exec("UPDATE reports SET message_chat_id=42 WHERE message_chat_id=99"); err != nil {
		t.Fatal(err)
	}
	if err := r.handleTelegram(context.Background(), botMessage(t, "42", "Исправлено", 123)); err != nil || !strings.Contains(ft.messages[len(ft.messages)-1], "Исправлено") {
		t.Fatalf("reply: %v %v", ft.messages, err)
	}
	if send(body, "") != 202 {
		t.Fatal("unsigned legacy report was rejected")
	}
	var total, linkedCount int
	if err := r.db.QueryRow("SELECT count(*), sum(telegram_id != 0) FROM reports").Scan(&total, &linkedCount); err != nil || total != 2 || linkedCount != 1 {
		t.Fatalf("anonymous identity inherited or replay persisted: %d/%d, %v", linkedCount, total, err)
	}
	if request(h, "POST", "/v1/telegram/unlink", "", map[string]string{"Authorization": "Bearer " + linked.Token}).Code != 204 ||
		send(body, auth) != 401 {
		t.Fatal("unlink did not revoke report key")
	}
}

func TestOwnerIsNeverInferredFromRecipient(t *testing.T) {
	for _, tc := range []struct {
		id, kind, owner string
		want            int64
	}{
		{"42", "private", "", 0},
		{"41", "private", "", 0},
		{"42", "group", "", 0},
		{"42", "group", "99", 99},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			t.Errorf("owner configuration should not call Telegram: %s", req.URL.Path)
			fmt.Fprintf(w, `{"ok":true,"result":{"id":%s,"type":%q}}`, tc.id, tc.kind)
		}))
		r := relay{tg: &telegram{base: server.URL, token: "tok", chat: "42", client: server.Client()}}
		err := r.configureTelegram("ReportTestBot", tc.owner, "https://reports.example.com")
		server.Close()
		if err != nil || r.owner != tc.want {
			t.Errorf("chat (%s, %s), explicit owner %q: got owner %d, err %v; want %d", tc.id, tc.kind, tc.owner, r.owner, err, tc.want)
		}
	}
}

func TestOwnerAdminAndReportFilters(t *testing.T) {
	ft, tg := newFakeTelegram(t)
	r, err := newRelay(nil, tg, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.db.Close()
	if err := r.configureTelegram("ReportTestBot", "42", "https://reports.example.com"); err != nil {
		t.Fatal(err)
	}
	h := r.routes()
	body := reportWithLogs("bypass_broken", "Не работает дольше 8 мин: Instagram", "aaaaaaaaaaaaaaaa")
	if w := post(h, body); w.Code != 202 {
		t.Fatalf("report: %d %s", w.Code, w.Body)
	}
	ctx := context.Background()
	if err := r.handleTelegram(ctx, botMessage(t, "11", "/admin", 0)); err != nil || len(ft.messages) != 0 {
		t.Fatalf("non-owner received login: %v %v", ft.messages, err)
	}
	if err := r.handleTelegram(ctx, botMessage(t, "42", "/admin", 0)); err != nil || len(ft.messages) != 1 {
		t.Fatalf("owner login: %v %v", ft.messages, err)
	}
	_, rest, _ := strings.Cut(ft.messages[0], "token=")
	code, _, _ := strings.Cut(rest, `"`)
	if w := request(h, "GET", "/admin", "", nil); strings.Contains(w.Body.String(), "aaaaaaaaaaaaaaaa") || w.Code != 200 {
		t.Fatalf("unauthenticated table: %d %s", w.Code, w.Body)
	}
	if w := request(h, "GET", "/admin/report/1", "", nil); w.Code != 404 {
		t.Fatalf("unauthenticated download: %d", w.Code)
	}
	exchange := request(h, "GET", "/admin/login?token="+code, "", nil)
	if exchange.Code != 303 || exchange.Header().Get("Location") != "/admin/login" ||
		exchange.Header().Get("Referrer-Policy") != "no-referrer" || len(exchange.Result().Cookies()) != 1 ||
		strings.Contains(exchange.Body.String(), code) {
		t.Fatalf("exchange status=%d location=%q", exchange.Code, exchange.Header().Get("Location"))
	}
	if replay := request(h, "GET", "/admin/login?token="+code, "", nil); replay.Code != 303 ||
		replay.Header().Get("Location") != "/admin" || len(replay.Result().Cookies()) != 0 {
		t.Fatalf("URL token was exchanged twice: %d", replay.Code)
	}
	confirmation := exchange.Result().Cookies()[0]
	if !confirmation.Secure || !confirmation.HttpOnly || confirmation.Value == code || confirmation.MaxAge != 60 {
		t.Fatalf("invalid confirmation cookie: %v", confirmation)
	}
	login := func(origin string) *httptest.ResponseRecorder {
		return request(h, "POST", "/admin/login", "", map[string]string{
			"Cookie": confirmation.Name + "=" + confirmation.Value, "Origin": origin,
		})
	}
	if w := request(h, "GET", "/admin/login", "", map[string]string{"Cookie": confirmation.Name + "=" + confirmation.Value}); w.Code != 200 ||
		w.Header().Get("Referrer-Policy") != "same-origin" || !strings.Contains(w.Body.String(), "<button>Войти</button>") || strings.Contains(w.Body.String(), code) {
		t.Fatalf("confirmation page: %d", w.Code)
	}
	if login("https://other.example.com").Code != 403 || login("").Code != 403 {
		t.Fatal("login should require the configured origin")
	}
	session := login("https://reports.example.com")
	if session.Code != 303 || len(session.Result().Cookies()) != 2 || login("https://reports.example.com").Code != 403 {
		t.Fatalf("login status/redeem: %d", session.Code)
	}
	c := session.Result().Cookies()[1]
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie attributes: %v", c)
	}
	headers := map[string]string{"Cookie": c.Name + "=" + c.Value}
	for _, tc := range []struct {
		path, contains string
		show           bool
	}{
		{"/admin?service=Instagram&since=0.1.68", "aaaaaaaaaaaaaaaa", true},
		{"/admin?service=Discord", "aaaaaaaaaaaaaaaa", false},
		{"/admin?since=99.0.1", "aaaaaaaaaaaaaaaa", false},
		{"/admin/report/1", "tls handshake timeout", true},
	} {
		w := request(h, "GET", tc.path, "", headers)
		if w.Code != 200 || strings.Contains(w.Body.String(), tc.contains) != tc.show {
			t.Fatalf("%s: %d %s", tc.path, w.Code, w.Body)
		}
	}
	headers["Origin"] = "https://other.example.com"
	if w := request(h, "POST", "/admin/logout", "", headers); w.Code != 403 {
		t.Fatalf("cross-origin logout: %d", w.Code)
	}
	headers["Origin"] = "https://reports.example.com"
	if w := request(h, "POST", "/admin/logout", "", headers); w.Code != 303 {
		t.Fatalf("same-origin logout: %d", w.Code)
	}
}

func TestAdminGroupsReportsByInstallServiceAndKind(t *testing.T) {
	r, err := newRelay(nil, nil, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.db.Close()
	r.owner, r.publicURL = 42, "https://reports.example.com"
	now := r.now().Truncate(time.Minute)
	session, err := randomToken()
	if err != nil {
		t.Fatal(err)
	}
	r.admin.sessions = map[string]time.Time{tokenHash(session): now.Add(time.Hour)}
	headers := map[string]string{"Cookie": adminCookie + "=" + session}
	const installA = "aaaaaaaaaaaaaaaa"
	const installB = "bbbbbbbbbbbbbbbb"
	for i, rep := range []Report{
		{Kind: "bypass_broken", Install: installA, Version: "2.0.106", Summary: "Не работает дольше 8 мин: Instagram, Threads"},
		{Kind: "bypass_broken", Install: installA, Version: "2.0.107", Summary: "Состояние у пользователя неизвестно; фоновая проверка не проходит 8 мин: Threads"},
		{Kind: "bypass_broken", Install: installB, Version: "2.0.107", Summary: "Не работает дольше 8 мин: Threads"},
		{Kind: "manual", Install: installA, Version: "2.0.107", Summary: "ручной отчёт"},
	} {
		if _, err := r.persistReport(t.Context(), &rep, rep.fingerprint(), now.Add(time.Duration(i-4)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	h := r.routes()
	page := func(path string) string {
		w := request(h, http.MethodGet, path, "", headers)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
		return w.Body.String()
	}
	grouped := page("/admin")
	for _, want := range []string{"Instagram — 1", "Threads — 2", "Отчётов: 2", "ручной отчёт", "Первый: " + adminTime(now.Add(-4*time.Minute).Unix()), "Последний: " + adminTime(now.Add(-3*time.Minute).Unix())} {
		if !strings.Contains(grouped, want) {
			t.Fatalf("missing %q in grouped table: %s", want, grouped)
		}
	}
	if strings.Count(grouped, "Отчётов:") != 4 {
		t.Fatalf("want four separated groups: %s", grouped)
	}
	filtered := page("/admin?service=Threads&version=2.0.107")
	if strings.Contains(filtered, "Instagram —") || strings.Contains(filtered, "Отчётов: 2") || !strings.Contains(filtered, "Threads — 2") {
		t.Fatalf("filters did not apply to groups and totals: %s", filtered)
	}
	groupPath := func(body string) string {
		t.Helper()
		for _, part := range strings.Split(body, `href="`)[1:] {
			href, _, _ := strings.Cut(part, `"`)
			path, err := url.Parse(html.UnescapeString(href))
			if err == nil && path.Query().Get("group_service") == "Threads" && path.Query().Get("install") == installA {
				return path.String()
			}
		}
		t.Fatalf("group link missing: %s", body)
		return ""
	}
	drill := page(groupPath(grouped))
	if !strings.Contains(drill, "/admin/report/1") || !strings.Contains(drill, "/admin/report/2") ||
		strings.Contains(drill, "/admin/report/3") || strings.Contains(drill, "/admin/report/4") {
		t.Fatalf("incorrect group membership: %s", drill)
	}
	if !strings.Contains(drill, `href="/admin">← К группам`) {
		t.Fatalf("back link from unfiltered table did not clear group filters: %s", drill)
	}
	list := "/admin?before=10&before_service=Threads&service=Threads&version=2.0.107"
	for _, path := range []string{groupPath(page(list)), groupPath(page(list)) + "&before=2&before_service=Discord"} {
		if got := page(path); !strings.Contains(got, `href="`+html.EscapeString(list)+`">← К группам`) {
			t.Fatalf("back link did not preserve original filters and cursor: %s", got)
		}
	}
	if got := page("/admin?group_service=Threads&kind=bypass_broken&install=" + installA); !strings.Contains(got, `href="/admin">← К группам`) {
		t.Fatalf("direct group link did not fall back to /admin: %s", got)
	}
}

func TestTelegramBodiesAndQuotas(t *testing.T) {
	_, tg := newFakeTelegram(t)
	r, err := newRelay(nil, tg, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.db.Close()
	r.botName = "ReportTestBot"
	h := r.routes()
	if w := request(h, "POST", "/v1/telegram/start", `{"install":"aaaaaaaaaaaaaaaa"} {}`, nil); w.Code != 400 {
		t.Fatalf("trailing JSON: %d", w.Code)
	}
	for route, limiter := range map[string]*limiter{"start": r.linkLimiter, "claim": r.claimLimiter, "unlink": r.unlinkLimiter} {
		path := "/v1/telegram/" + route
		if w := request(h, "POST", path, strings.Repeat(" ", 513), nil); w.Code != 413 {
			t.Fatalf("%s oversize: %d", route, w.Code)
		}
		limiter.global = 0
		if w := request(h, "POST", path, "", nil); w.Code != 429 || w.Header().Get("Retry-After") == "" {
			t.Fatalf("%s rate limit: %d", route, w.Code)
		}
	}
}
