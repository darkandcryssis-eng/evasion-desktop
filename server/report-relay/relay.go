package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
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
	manualEvery            = time.Minute
	maxConcurrentAnonymous = 2
	maxConcurrentSigned    = 2
	deliveryTimeout        = 20 * time.Second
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
	gh             *github
	tg             *telegram
	db             *sql.DB
	geo            func(net.IP) location
	botName        string
	owner          int64
	publicURL      string
	admin          adminSessions
	linkLimiter    *limiter
	claimLimiter   *limiter
	unlinkLimiter  *limiter
	loginLimiter   *limiter
	now            func() time.Time
	limiter        *limiter
	heartbeatLimit *limiter
	signedLimiter  *limiter
	authLimiter    *limiter
	anonymousSlots chan struct{}
	signedSlots    chan struct{}
	trustXFF       bool

	mu       sync.Mutex
	inFlight map[string]bool
	labeled  atomic.Bool
	// manualLast — когда с установки последний раз пришёл ручной отчёт.
	manualLast map[string]time.Time
}

func newRelay(gh *github, tg *telegram, stateDir string, trustXFF bool) (*relay, error) {
	db, err := openReports(stateDir)
	if err != nil {
		return nil, err
	}
	signedLimiter := newLimiter()
	signedLimiter.global = 200
	authLimiter := newLimiter()
	authLimiter.global, authLimiter.perIP = -1, 100
	claimLimiter := newLimiter()
	claimLimiter.window, claimLimiter.global, claimLimiter.perIP = linkWindow, 6000, 300
	heartbeatLimit := newLimiter()
	heartbeatLimit.window, heartbeatLimit.global, heartbeatLimit.perIP = time.Minute, 1200, 120
	return &relay{
		gh: gh, tg: tg, db: db, now: time.Now, trustXFF: trustXFF,
		limiter: newLimiter(), signedLimiter: signedLimiter, authLimiter: authLimiter, linkLimiter: newLimiter(),
		claimLimiter: claimLimiter, unlinkLimiter: newLimiter(), loginLimiter: newLimiter(),
		heartbeatLimit: heartbeatLimit,
		anonymousSlots: make(chan struct{}, maxConcurrentAnonymous), signedSlots: make(chan struct{}, maxConcurrentSigned),
		inFlight: map[string]bool{}, manualLast: map[string]time.Time{},
	}, nil
}

func (r *relay) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	mux.HandleFunc("POST /v1/report", r.checkOrigin(r.handleReport, false))
	mux.HandleFunc("POST /v1/heartbeat", r.checkOrigin(r.handleHeartbeat, false))
	mux.HandleFunc("POST /v1/hints", r.checkOrigin(r.handleHintSubmit, false))
	mux.HandleFunc("GET /v1/hints", r.checkOrigin(r.handleHintQuery, false))
	mux.HandleFunc("POST /v1/telegram/start", r.checkOrigin(r.startLink, false))
	mux.HandleFunc("POST /v1/telegram/claim", r.checkOrigin(r.claimLink, false))
	mux.HandleFunc("POST /v1/telegram/unlink", r.checkOrigin(r.unlink, false))
	r.adminRoutes(mux)
	return mux
}

func reply(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": status/100 == 2, "message": msg})
}

func retryLater(w http.ResponseWriter, delay time.Duration, msg string) {
	w.Header().Set("Retry-After", strconv.Itoa(max(1, int(delay/time.Second))))
	reply(w, http.StatusTooManyRequests, msg)
}

func normalizedOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Path != "" ||
		u.ForceQuery || u.RawQuery != "" || strings.Contains(raw, "#") || strings.HasSuffix(u.Host, ":") ||
		(u.Scheme != "https" && u.Scheme != "http") {
		return ""
	}
	host := strings.ToLower(u.Host)
	if (u.Scheme == "https" && u.Port() == "443") || (u.Scheme == "http" && u.Port() == "80") {
		host = strings.TrimSuffix(host, ":"+u.Port())
	}
	return u.Scheme + "://" + host
}

func (r *relay) checkOrigin(next http.HandlerFunc, required bool) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		origin := req.Header.Values("Origin")
		if len(origin) != 0 || required {
			configured := normalizedOrigin(r.publicURL)
			if len(origin) != 1 || configured == "" || normalizedOrigin(origin[0]) != configured {
				reply(w, http.StatusForbidden, "invalid origin")
				return
			}
		}
		next(w, req)
	}
}

func readRequestBody(w http.ResponseWriter, req *http.Request, maxBytes int64) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, maxBytes))
	var oversized *http.MaxBytesError
	switch {
	case errors.As(err, &oversized):
		reply(w, http.StatusRequestEntityTooLarge, "request body too large")
	case err != nil:
		reply(w, http.StatusBadRequest, "bad request body")
	default:
		return body, true
	}
	return nil, false
}

func emptyRequestBody(w http.ResponseWriter, req *http.Request) bool {
	body, ok := readRequestBody(w, req, 512)
	if !ok {
		return false
	}
	if len(body) != 0 {
		reply(w, http.StatusBadRequest, "request body must be empty")
		return false
	}
	return true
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
	auth := req.Header.Get("X-Evasion-Signature")
	now := r.now()
	if auth != "" && !r.authLimiter.allow(ip, now) {
		retryLater(w, r.authLimiter.window, "rate limited")
		return
	}
	slots := r.anonymousSlots
	if linkID, _, _, err := parseReportSignature(auth, now); err == nil {
		known, err := r.knownReportKey(req.Context(), linkID)
		if err != nil {
			reply(w, http.StatusBadGateway, "upstream")
			return
		}
		if known {
			slots = r.signedSlots
		}
	}
	if slots == r.anonymousSlots && !r.limiter.allow(ip, now) {
		retryLater(w, r.limiter.window, "rate limited")
		return
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		retryLater(w, time.Second, "report intake busy")
		return
	}
	var rep Report
	body, ok := readRequestBody(w, req, maxBody)
	if !ok {
		return
	}
	if json.Unmarshal(body, &rep) != nil {
		reply(w, http.StatusBadRequest, "bad json")
		return
	}
	if auth != "" {
		if err := r.authenticateReport(req.Context(), &rep, body, auth); err != nil {
			if errors.Is(err, errReportAuth) {
				reply(w, http.StatusUnauthorized, "invalid signature")
			} else {
				reply(w, http.StatusBadGateway, "upstream")
			}
			return
		}
		if !r.signedLimiter.allow(ip, r.now()) {
			retryLater(w, r.signedLimiter.window, "rate limited")
			return
		}
	}
	if err := rep.validate(); err != nil {
		reply(w, http.StatusBadRequest, "invalid: "+err.Error())
		return
	}
	if r.geo != nil {
		rep.geo = r.geo(net.ParseIP(ip))
	}
	id, err := r.accept(req.Context(), &rep)
	if errors.Is(err, errTooSoon) {
		retryLater(w, manualEvery, "too soon")
		return
	}
	if errors.Is(err, errGroupBusy) {
		retryLater(w, time.Second, "report group busy")
		return
	}
	if err != nil {
		log.Printf("report %s: доставка: %v", rep.Kind, err)
		reply(w, http.StatusBadGateway, "upstream")
		return
	}
	reply(w, http.StatusAccepted, id)
}

var errGroupBusy = errors.New("report group busy")

// accept доставляет отчёт: новую ошибку — целиком (задача GitHub и/или файл
// в Telegram); повтор от новой установки — тоже файлом (до tgFilesPerDay в день),
// повтор с той же установки — в суточную сводку Telegram.
// Ошибка доставки новой ошибки возвращается клиенту, и он пришлёт отчёт снова.
func (r *relay) accept(ctx context.Context, rep *Report) (string, error) {
	var state signedDelivery
	var err error
	signatureKey := ""
	if rep.EventID != "" {
		if existingFP, ok := r.lookupEventID(ctx, rep.EventID); ok {
			return "fp_" + existingFP, nil
		}
	}
	if rep.signature != "" {
		signatureKey = "signature:" + rep.signature
		state, err = r.signedDelivery(ctx, rep.signature)
		if err != nil {
			return "", err
		}
		if state.delivered {
			return "fp_" + state.fingerprint, nil
		}
	}
	fp := rep.fingerprint()
	key := fp
	if rep.Kind == "manual" {
		fp, key = rep.manualID(), "manual:"+rep.Install
	} else if r.gh != nil && !r.tg.enabled() {
		fp = rep.legacyFingerprint()
		key = fp
	}
	if state.fingerprint != "" {
		fp = state.fingerprint
		if rep.Kind != "manual" {
			key = fp
		}
	}
	r.mu.Lock()
	if r.inFlight[key] || (signatureKey != "" && r.inFlight[signatureKey]) {
		r.mu.Unlock()
		return "", errGroupBusy
	}
	r.inFlight[key] = true
	if signatureKey != "" {
		r.inFlight[signatureKey] = true
	}
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.inFlight, key)
		delete(r.inFlight, signatureKey)
		r.mu.Unlock()
	}()

	now := r.now().UTC()
	if rep.EventID != "" {
		if existingFP, ok := r.lookupEventID(ctx, rep.EventID); ok {
			return "fp_" + existingFP, nil
		}
	}
	if rep.signature != "" {
		state, err = r.signedDelivery(ctx, rep.signature)
		if err != nil {
			return "", err
		}
		if state.delivered {
			return "fp_" + state.fingerprint, nil
		}
		if state.fingerprint != "" && state.fingerprint != fp {
			return "", errGroupBusy
		}
	}
	if rep.Kind == "manual" {
		r.mu.Lock()
		for k, t := range r.manualLast {
			if now.Sub(t) >= manualEvery {
				delete(r.manualLast, k)
			}
		}
		_, tooSoon := r.manualLast[rep.Install]
		r.mu.Unlock()
		if tooSoon {
			return "", errTooSoon
		}
	}
	id := state.reportID
	if id == 0 {
		id, err = r.persistReport(ctx, rep, fp, now)
		if err != nil {
			return "", err
		}
	}
	network, cancel := context.WithTimeout(context.WithoutCancel(ctx), deliveryTimeout)
	defer cancel()
	var e *entry
	var digest bool
	if rep.Kind == "manual" {
		err = r.deliverManual(network, rep, fp)
	} else {
		e, digest, err = r.deliverGrouped(network, rep, fp, now)
	}
	if err != nil {
		return "", err
	}
	saveCtx, cancelSave := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancelSave()
	if err := r.finishReport(saveCtx, rep, id, fp, e, digest); err != nil {
		return "", err
	}
	if rep.EventID != "" {
		r.recordEventID(saveCtx, rep.EventID, fp)
	}
	if rep.Kind == "manual" {
		r.mu.Lock()
		r.manualLast[rep.Install] = now
		r.mu.Unlock()
	}
	return "fp_" + fp, nil
}

func (r *relay) deliverGrouped(ctx context.Context, rep *Report, fp string, now time.Time) (*entry, bool, error) {
	e, err := r.group(ctx, fp)
	if err != nil {
		return nil, false, err
	}
	previous := 0
	fresh := e == nil
	if r.gh != nil {
		if r.labeled.CompareAndSwap(false, true) {
			r.gh.ensureLabel(ctx, labelAuto, "b60205")
			for k := range kinds {
				r.gh.ensureLabel(ctx, k, "ededed")
			}
		}
		if e == nil && r.tg.enabled() {
			e, err = r.group(ctx, rep.legacyFingerprint())
			if err != nil {
				return nil, false, err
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
				return nil, false, err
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
				return nil, false, err
			}
			e.Issue, link = is.Number, is.HTMLURL
		}
		if r.tg.enabled() {
			name := fmt.Sprintf("evasion-%s-%s.md", rep.Kind, fp)
			if err := r.deliverReport(ctx, rep, fp, e, link, name); err != nil {
				if r.gh == nil {
					return nil, false, err
				}
				log.Printf("telegram: %v", err) // задача в GitHub уже есть
			}
		}
		log.Printf("report %s fp=%s → новая ошибка (issue #%d)", rep.Kind, fp, e.Issue)
		return e, false, nil
	}
	newInstall := !slices.Contains(e.Installs, rep.Install)
	e.note(rep, now)
	day := dayOf(now)
	if e.Day != day {
		e.Day, e.DayCount, e.DayFiles = day, 0, 0
	}
	if r.gh != nil && e.Issue > 0 && e.DayCount < commentsPerDay {
		if err := r.gh.comment(ctx, e.Issue, commentBody(rep, e)); err != nil {
			return nil, false, err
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
	log.Printf("report %s fp=%s → повтор ×%d", rep.Kind, fp, e.Count)
	return e, r.tg.enabled() && !sentFile, nil
}

// acceptManual доставляет ручной отчёт («Отправить разработчикам») всегда
// целиком: у всех ручных отчётов одинаковое описание, и склейка по отпечатку
// прятала бы отчёты разных людей за счётчиком повторов.
func (r *relay) deliverManual(ctx context.Context, rep *Report, id string) error {
	link := ""
	if r.gh != nil {
		is, err := r.gh.createIssue(ctx, issueTitle(rep), issueBody(rep, id, 0), []string{labelAuto, rep.Kind})
		if err != nil {
			return err
		}
		link = is.HTMLURL
	}
	if r.tg.enabled() {
		name := fmt.Sprintf("evasion-%s-%s.md", rep.Kind, id)
		if err := r.deliverReport(ctx, rep, id, nil, link, name); err != nil {
			if r.gh == nil {
				return err
			}
			log.Printf("telegram: %v", err)
		}
	}
	log.Printf("report manual id=%s install=%s → доставлен", id, rep.Install)
	return nil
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
	return strings.ReplaceAll(s, "```", "'''")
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
		if left := room/3 - b.Len() - 96; left > 0 {
			logs := fence(truncateUTF8Bytes(rep.Logs, left, true))
			b.WriteString("\n<details><summary>Журнал</summary>\n\n```text\n" + logs + "\n```\n</details>\n")
		}
	}
	if data, err := boundedDiagnostic(rep.Report, false); err == nil && len(data) > 0 && room-b.Len() > 120 {
		js := fence(truncateUTF8Bytes(string(data), room-b.Len()-120, false))
		b.WriteString("\n<details><summary>Диагностика (отчёт без секретов)</summary>\n\n```json\n" + js + "\n```\n</details>\n")
	}
	return b.String()
}

func truncateUTF8Bytes(s string, limit int, keepTail bool) string {
	if len(s) <= limit {
		return s
	}
	if limit < len("…") {
		return ""
	}
	limit -= len("…")
	if keepTail {
		i := len(s) - limit
		for i < len(s) && !utf8.RuneStart(s[i]) {
			i++
		}
		return "…" + s[i:]
	}
	for !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit] + "…"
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
	mu        sync.Mutex
	window    time.Duration
	perIP     int
	global    int
	hits      map[string][]time.Time
	all       []time.Time
	lastSweep time.Time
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
	if (l.global >= 0 && len(l.all) >= l.global) || len(h) >= l.perIP {
		if len(h) > 0 {
			l.hits[ip] = h
		}
		return false
	}
	if len(h) == 0 && len(l.hits) >= 10000 && now.Sub(l.lastSweep) >= time.Minute { // защита памяти от перебора адресов
		l.lastSweep = now
		for k, v := range l.hits {
			if len(recent(v, now, l.window)) == 0 {
				delete(l.hits, k)
			}
		}
	}
	if len(h) > 0 || len(l.hits) < 10000 {
		l.hits[ip] = append(h, now)
	}
	if l.global >= 0 {
		l.all = append(l.all, now)
	}
	return true
}
