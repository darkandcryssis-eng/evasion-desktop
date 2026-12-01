package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	labelAuto        = "auto-report"
	commentsPerDay   = 10  // на одну ошибку; остальные повторы только считаются
	installsPerIssue = 500 // сколько разных установок помнить на ошибку
	bodyLimit        = 60000
	// tgFilesPerDay — сколько файлов в день присылать по одной ошибке от новых
	// установок. У каждого человека своя сеть и свой журнал: «Обход не помогает»
	// у троих — это три разных случая, и счётчик вместо файла их прятал.
	tgFilesPerDay = 20
	// manualEvery — ручной отчёт с одной установки не чаще раза в минуту:
	// защита от двойного нажатия и спама.
	manualEvery = time.Minute
)

// errTooSoon — ручной отчёт с этой установки уже пришёл меньше manualEvery назад.
var errTooSoon = errors.New("too soon")

// entry — что сервер помнит об ошибке с данным отпечатком.
type entry struct {
	Issue     int       `json:"issue"`
	Count     int       `json:"count"`
	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
	Day       string    `json:"day"`
	DayCount  int       `json:"dayComments"`
	DayFiles  int       `json:"dayFiles"`
	Installs  []string  `json:"installs"`
	Versions  []string  `json:"versions"`
}

type relay struct {
	gh          *github
	tg          *telegram
	db          *sql.DB
	geo         func(net.IP) location
	botName     string
	owner       int64
	publicURL   string
	admin       adminSessions
	linkLimiter *limiter
	now         func() time.Time
	limiter     *limiter
	trustXFF    bool

	mu      sync.Mutex // сериализует работу с GitHub и состоянием
	labeled bool
	// manualLast — когда с установки последний раз пришёл ручной отчёт.
	manualLast map[string]time.Time
}

func newRelay(gh *github, tg *telegram, stateDir string, trustXFF bool) (*relay, error) {
	db, err := openReports(stateDir)
	if err != nil {
		return nil, err
	}
	return &relay{gh: gh, tg: tg, db: db, now: time.Now, limiter: newLimiter(), linkLimiter: newLimiter(), trustXFF: trustXFF, manualLast: map[string]time.Time{}}, nil
}

func (r *relay) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	mux.HandleFunc("POST /v1/report", r.handleReport)
	mux.HandleFunc("POST /v1/telegram/start", r.startLink)
	mux.HandleFunc("POST /v1/telegram/claim", r.claimLink)
	mux.HandleFunc("POST /v1/telegram/unlink", r.unlink)
	r.adminRoutes(mux)
	return mux
}

func reply(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": status/100 == 2, "message": msg})
}

// clientIP нужен лимитеру и GeoIP и живёт лишь в памяти: адреса не пишутся
// ни в журнал, ни в состояние, ни в GitHub.
func (r *relay) clientIP(req *http.Request) string {
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		host = req.RemoteAddr
	}
	if ip := net.ParseIP(host); r.trustXFF && ip != nil && ip.IsLoopback() {
		if v := strings.TrimSpace(req.Header.Get("X-Real-IP")); net.ParseIP(v) != nil {
			return v
		}
	}
	return host
}

func (r *relay) handleReport(w http.ResponseWriter, req *http.Request) {
	ip := r.clientIP(req)
	if !r.limiter.allow(ip, r.now()) {
		reply(w, http.StatusTooManyRequests, "rate limited")
		return
	}
	var rep Report
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, maxBody))
	if err != nil || json.Unmarshal(body, &rep) != nil {
		reply(w, http.StatusBadRequest, "bad json")
		return
	}
	if err := rep.validate(); err != nil {
		reply(w, http.StatusBadRequest, "invalid: "+err.Error())
		return
	}
	if r.geo != nil {
		rep.geo = r.geo(net.ParseIP(ip))
	}
	if auth := req.Header.Get("X-Evasion-Signature"); auth != "" {
		if err := r.authenticateReport(req.Context(), &rep, body, auth); err != nil {
			if errors.Is(err, errReportAuth) {
				reply(w, http.StatusUnauthorized, "invalid signature")
			} else {
				reply(w, http.StatusBadGateway, "upstream")
			}
			return
		}
	}
	id, err := r.accept(req.Context(), &rep)
	if errors.Is(err, errTooSoon) {
		reply(w, http.StatusTooManyRequests, "too soon")
		return
	}
	if err != nil {
		log.Printf("report %s: доставка: %v", rep.Kind, err)
		reply(w, http.StatusBadGateway, "upstream")
		return
	}
	reply(w, http.StatusAccepted, id)
}

// accept доставляет отчёт: новую ошибку — целиком (задача GitHub и/или файл
// в Telegram); повтор от новой установки — тоже файлом (до tgFilesPerDay в день),
// повтор с той же установки — в суточную сводку Telegram.
// Ошибка доставки новой ошибки возвращается клиенту, и он пришлёт отчёт снова.
func (r *relay) accept(ctx context.Context, rep *Report) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if rep.signature != "" {
		var fp string
		err := r.db.QueryRowContext(ctx, "SELECT fingerprint FROM signed_requests WHERE signature = ?", rep.signature).Scan(&fp)
		if err == nil {
			return "fp_" + fp, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return "", err
		}
	}
	if rep.Kind == "manual" {
		return r.acceptManual(ctx, rep)
	}
	fp := rep.fingerprint()
	if r.gh != nil && !r.tg.enabled() {
		fp = rep.legacyFingerprint()
	}
	now := r.now().UTC()
	e, err := r.group(ctx, fp)
	if err != nil {
		return "", err
	}
	previous := 0
	fresh := e == nil
	if r.gh != nil {
		if !r.labeled {
			r.gh.ensureLabel(ctx, labelAuto, "b60205")
			for k := range kinds {
				r.gh.ensureLabel(ctx, k, "ededed")
			}
			r.labeled = true
		}
		if e == nil && r.tg.enabled() {
			e, err = r.group(ctx, rep.legacyFingerprint())
			if err != nil {
				return "", err
			}
			if e != nil {
				previous, e = e.Issue, nil
			}
		}
		if e != nil && e.Issue > 0 {
			is, err := r.gh.getIssue(ctx, e.Issue)
			var ae *apiError
			switch {
			case errors.As(err, &ae) && (ae.Status == http.StatusNotFound || ae.Status == http.StatusGone):
				e, fresh = nil, true // задачу удалили — начнём заново
			case err != nil:
				return "", err
			case is.State == "closed":
				previous, e, fresh = is.Number, nil, true // исправлено, но вернулось
			}
		}
	}
	if fresh {
		e = &entry{FirstSeen: now, Day: dayOf(now)}
		e.note(rep, now)
		link := ""
		if r.gh != nil {
			is, err := r.gh.createIssue(ctx, issueTitle(rep), issueBody(rep, fp, previous), []string{labelAuto, rep.Kind})
			if err != nil {
				return "", err
			}
			e.Issue, link = is.Number, is.HTMLURL
		}
		if r.tg.enabled() {
			name := fmt.Sprintf("evasion-%s-%s.md", rep.Kind, fp)
			if err := r.deliverReport(ctx, rep, fp, e, link, name); err != nil {
				if r.gh == nil {
					return "", err
				}
				log.Printf("telegram: %v", err) // задача в GitHub уже есть
			}
		}
		if err := r.storeReport(ctx, rep, fp, e, now, false); err != nil {
			return "", err
		}
		log.Printf("report %s fp=%s → новая ошибка (issue #%d)", rep.Kind, fp, e.Issue)
		return "fp_" + fp, nil
	}
	newInstall := !slices.Contains(e.Installs, rep.Install)
	e.note(rep, now)
	day := dayOf(now)
	if e.Day != day {
		e.Day, e.DayCount, e.DayFiles = day, 0, 0
	}
	if r.gh != nil && e.Issue > 0 && e.DayCount < commentsPerDay {
		if err := r.gh.comment(ctx, e.Issue, commentBody(rep, e)); err != nil {
			return "", err
		}
		e.DayCount++
	}
	sentFile := false
	if r.tg.enabled() && newInstall && e.DayFiles < tgFilesPerDay {
		// Новый человек с уже известной ошибкой — его журнал целиком.
		name := fmt.Sprintf("evasion-%s-%s-%s.md", rep.Kind, fp, rep.Install)
		if err := r.deliverReport(ctx, rep, fp, e, "", name); err != nil {
			log.Printf("telegram: %v", err)
		} else {
			e.DayFiles++
			sentFile = true
		}
	}
	if err := r.storeReport(ctx, rep, fp, e, now, r.tg.enabled() && !sentFile); err != nil {
		return "", err
	}
	log.Printf("report %s fp=%s → повтор ×%d", rep.Kind, fp, e.Count)
	return "fp_" + fp, nil
}

// acceptManual доставляет ручной отчёт («Отправить разработчикам») всегда
// целиком: у всех ручных отчётов одинаковое описание, и склейка по отпечатку
// прятала бы отчёты разных людей за счётчиком повторов.
func (r *relay) acceptManual(ctx context.Context, rep *Report) (string, error) {
	now := r.now().UTC()
	for k, t := range r.manualLast {
		if now.Sub(t) >= manualEvery {
			delete(r.manualLast, k)
		}
	}
	if _, ok := r.manualLast[rep.Install]; ok {
		return "", errTooSoon
	}
	id := rep.manualID()
	link := ""
	if r.gh != nil {
		is, err := r.gh.createIssue(ctx, issueTitle(rep), issueBody(rep, id, 0), []string{labelAuto, rep.Kind})
		if err != nil {
			return "", err
		}
		link = is.HTMLURL
	}
	if r.tg.enabled() {
		name := fmt.Sprintf("evasion-%s-%s.md", rep.Kind, id)
		if err := r.deliverReport(ctx, rep, id, nil, link, name); err != nil {
			if r.gh == nil {
				return "", err
			}
			log.Printf("telegram: %v", err)
		}
	}
	if err := r.storeReport(ctx, rep, id, nil, now, false); err != nil {
		return "", err
	}
	r.manualLast[rep.Install] = now
	log.Printf("report manual id=%s install=%s → доставлен", id, rep.Install)
	return "fp_" + id, nil
}

func (e *entry) note(rep *Report, now time.Time) {
	e.Count++
	e.LastSeen = now
	if !slices.Contains(e.Installs, rep.Install) && len(e.Installs) < installsPerIssue {
		e.Installs = append(e.Installs, rep.Install)
	}
	if !slices.Contains(e.Versions, rep.Version) {
		e.Versions = append(e.Versions, rep.Version)
		if len(e.Versions) > 20 {
			e.Versions = e.Versions[len(e.Versions)-20:]
		}
	}
}

// Текст из отчёта попадает в Markdown: прячем его в блоки кода, а тройные
// кавычки и упоминания обезвреживаем.
func fence(s string) string {
	return strings.ReplaceAll(s, "```", "ʼʼʼ")
}

func noMention(s string) string { return strings.ReplaceAll(s, "@", "＠") }

func issueTitle(rep *Report) string {
	t := kinds[rep.Kind]
	if s := rep.Summary; s != "" {
		if r := []rune(s); len(r) > 90 {
			s = string(r[:90]) + "…"
		}
		t += ": " + s
	}
	return noMention(t)
}

func meta(rep *Report) string {
	build := rep.Build
	if len(build) > 12 {
		build = build[:12]
	}
	return fmt.Sprintf("| Версия | Сборка | Платформа | Установка | Время у клиента |\n|---|---|---|---|---|\n| %s | %s | %s | `%s` | %s |\n",
		rep.Version, orDash(build), rep.Platform, rep.Install, orDash(noMention(scrub(rep.At, 40))))
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func details(rep *Report, room int) string {
	var b strings.Builder
	if rep.Summary != "" {
		b.WriteString("\n**Сообщение**\n```text\n" + fence(rep.Summary) + "\n```\n")
	}
	if rep.Stack != "" {
		b.WriteString("\n**Стек**\n```text\n" + fence(rep.Stack) + "\n```\n")
	}
	if rep.Logs != "" {
		logs := fence(noMention(rep.Logs))
		if left := room/3 - b.Len(); len(logs) > left && left > 0 {
			logs = "… (начало обрезано)\n" + logs[len(logs)-left:]
		}
		b.WriteString("\n<details><summary>Журнал</summary>\n\n```text\n" + logs + "\n```\n</details>\n")
	}
	if len(rep.Report) > 0 {
		var pretty bytes.Buffer
		if json.Indent(&pretty, rep.Report, "", "  ") != nil {
			pretty.Write(rep.Report)
		}
		js := fence(noMention(pretty.String()))
		left := room - b.Len() - 120
		if len(js) > left {
			if left < 0 {
				left = 0
			}
			js = js[:left] + "\n… (обрезано)"
		}
		b.WriteString("\n<details><summary>Диагностика (отчёт без секретов)</summary>\n\n```json\n" + js + "\n```\n</details>\n")
	}
	return b.String()
}

func issueBody(rep *Report, fp string, previous int) string {
	head := "Автоматический отчёт Evasion.\n\n" + meta(rep)
	if previous > 0 {
		head += fmt.Sprintf("\n> Похоже на закрытую #%d — ошибка вернулась.\n", previous)
	}
	tail := fmt.Sprintf("\n<sub>Отпечаток `%s`. Повторы этой ошибки добавляются комментариями.</sub>\n", fp)
	return head + details(rep, bodyLimit-len(head)-len(tail)) + tail
}

func commentBody(rep *Report, e *entry) string {
	head := fmt.Sprintf("Повтор №%d · установок: %d · версии: %s\n\n%s", e.Count, len(e.Installs), strings.Join(e.Versions, ", "), meta(rep))
	return head + details(rep, bodyLimit-len(head))
}

// limiter — простое скользящее окно: не больше perIP отчётов с одного адреса
// за window и не больше global отчётов всего за window.
type limiter struct {
	mu     sync.Mutex
	window time.Duration
	perIP  int
	global int
	hits   map[string][]time.Time
	all    []time.Time
}

func newLimiter() *limiter {
	return &limiter{window: time.Hour, perIP: 20, global: 600, hits: map[string][]time.Time{}}
}

func recent(ts []time.Time, now time.Time, window time.Duration) []time.Time {
	i := 0
	for i < len(ts) && now.Sub(ts[i]) >= window {
		i++
	}
	return ts[i:]
}

func (l *limiter) allow(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.all = recent(l.all, now, l.window)
	h := recent(l.hits[ip], now, l.window)
	if len(h) == 0 {
		delete(l.hits, ip)
	}
	if len(l.all) >= l.global || len(h) >= l.perIP {
		if len(h) > 0 {
			l.hits[ip] = h
		}
		return false
	}
	l.hits[ip] = append(h, now)
	l.all = append(l.all, now)
	if len(l.hits) > 10000 { // защита памяти от перебора адресов
		for k, v := range l.hits {
			if len(recent(v, now, l.window)) == 0 {
				delete(l.hits, k)
			}
		}
	}
	return true
}
