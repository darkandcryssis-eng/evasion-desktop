package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"github.com/fitting-1c/evasion/dnsshield"
)

// Автоотправка отчётов об ошибках разработчикам.
//
// Отчёт уходит на сервис report-relay (server/report-relay), а тот заводит
// задачу в приватном репозитории GitHub. Токена GitHub в приложении нет.
// Отправка включается только с согласия пользователя; ручная кнопка
// «Отправить разработчикам» работает и без него, потому что это явное действие.
//
// Что уходит: тип сбоя, версия, платформа, случайный идентификатор установки,
// короткое сообщение и стек Go после scrubReportText/scrubStack, плюс тот же
// отчёт без секретов, что сохраняется в «Диагностике». Журналы движка целиком,
// конфиги, адреса и пути не уходят.

// reportEndpoint задаёт сборка релиза:
// -ldflags "-X main.reportEndpoint=https://reports.example.com/v1/report".
// Пустой — автоотправка недоступна (локальные сборки).
var reportEndpoint string

// reportFallbackEndpoints — необязательный список запасных HTTPS-зеркал через
// запятую (-ldflags "-X main.reportFallbackEndpoints=https://mirror.example/v1/report").
var reportFallbackEndpoints string

const (
	reportKindAppCrash    = "app_crash"
	reportKindEngineCrash = "engine_crash"
	reportKindGaveUp      = "engine_gave_up"
	reportKindStartFailed = "engine_start_failed"
	// reportKindBypassBroken — обход запущен, но сервисы так и не открываются
	// (см. health_watch.go). Мелкие разовые сбои сюда не попадают.
	reportKindBypassBroken = "bypass_broken"
	reportKindManual       = "manual"

	autoReportRepeat   = 6 * time.Hour  // одна и та же ошибка — не чаще
	autoReportPerDay   = 10             // автоматических отчётов в сутки
	autoReportMaxAge   = 72 * time.Hour // неотправленный отчёт устаревает
	autoReportOutbox   = 20             // файлов в очереди
	autoReportInterval = 15 * time.Minute
)

type autoReportSettings struct {
	Enabled   bool              `json:"enabled"`
	Asked     bool              `json:"asked"`
	Install   string            `json:"install"`
	CrashSeen string            `json:"crashSeen,omitempty"`
	Sent      map[string]string `json:"sent,omitempty"`
	Day       string            `json:"day,omitempty"`
	DayCount  int               `json:"dayCount,omitempty"`
}

// autoReportPayload — контракт с server/report-relay (Report).
type autoReportPayload struct {
	Schema   int         `json:"schema"`
	EventID  string      `json:"event_id,omitempty"`
	Kind     string      `json:"kind"`
	At       string      `json:"at"`
	Version  string      `json:"version"`
	Build    string      `json:"build"`
	Platform string      `json:"platform"`
	Install  string      `json:"install"`
	Summary  string      `json:"summary"`
	Stack    string      `json:"stack"`
	Logs     string      `json:"logs,omitempty"`
	Report   *safeReport `json:"report,omitempty"`

	// logLines — сырые строки журнала; enqueue вычищает их и кладёт в Logs.
	logLines []string
}

const (
	reportLogLine  = 400      // символов в строке журнала
	reportLogBytes = 48 << 10 // журнала в одном отчёте
)

// ErrorReportsState — то, что видит интерфейс.
type ErrorReportsState struct {
	Available bool `json:"available"`
	Enabled   bool `json:"enabled"`
	Asked     bool `json:"asked"`
}

type autoReporter struct {
	mu              sync.Mutex
	sendMu          sync.Mutex
	linkMu          sync.Mutex
	dir             string // <data>/reports: settings.json и очередь outbox/
	endpoint        string
	fallbacks       []string
	client          *http.Client
	reserveClient   *http.Client
	now             func() time.Time
	settings        autoReportSettings
	link            reportTelegramLink
	claim           string
	wake            chan struct{}
	heartbeatCancel context.CancelFunc
}

func validReportEndpoint(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil
}

func parseFallbackEndpoints(raw, primary string) []string {
	if raw == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" || part == primary || !validReportEndpoint(part) || slices.Contains(out, part) {
			continue
		}
		out = append(out, part)
	}
	return out
}

func newReserveHTTPClient() *http.Client {
	proxyURL, _ := url.Parse("http://" + dnsshield.ReserveProxyAddress)
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyURL(proxyURL)
	return &http.Client{Timeout: 20 * time.Second, Transport: tr}
}

func newAutoReporter(dir, endpoint string) *autoReporter {
	r := &autoReporter{
		dir:           dir,
		client:        &http.Client{Timeout: 30 * time.Second},
		reserveClient: newReserveHTTPClient(),
		now:           time.Now,
		wake:          make(chan struct{}, 1),
	}
	if validReportEndpoint(endpoint) {
		r.endpoint = endpoint
		r.fallbacks = parseFallbackEndpoints(reportFallbackEndpoints, endpoint)
	}
	if b, err := os.ReadFile(r.settingsPath()); err == nil && len(b) < 1<<20 {
		_ = json.Unmarshal(b, &r.settings)
	}
	if len(r.settings.Install) != 16 {
		var id [8]byte
		_, _ = rand.Read(id[:])
		r.settings.Install = hex.EncodeToString(id[:])
		_ = r.saveLocked()
	}
	r.loadTelegramLink()
	return r
}

func (r *autoReporter) settingsPath() string { return filepath.Join(r.dir, "settings.json") }
func (r *autoReporter) outboxDir() string    { return filepath.Join(r.dir, "outbox") }

func (r *autoReporter) saveLocked() error {
	if err := os.MkdirAll(r.dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(r.settings, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(r.settingsPath(), b)
}

func (r *autoReporter) state() ErrorReportsState {
	r.mu.Lock()
	defer r.mu.Unlock()
	return ErrorReportsState{Available: r.endpoint != "", Enabled: r.endpoint != "" && r.settings.Enabled, Asked: r.settings.Asked}
}

func (r *autoReporter) setEnabled(on bool) error {
	r.mu.Lock()
	r.settings.Enabled, r.settings.Asked = on, true
	if !on && r.heartbeatCancel != nil {
		r.heartbeatCancel()
	}
	err := r.saveLocked()
	r.mu.Unlock()
	if !on {
		// Согласие отозвано — неотправленные автоматические отчёты удаляем.
		files, _ := filepath.Glob(filepath.Join(r.outboxDir(), "a-*.json"))
		for _, f := range files {
			_ = os.Remove(f)
		}
	}
	return err
}

// enqueue кладёт отчёт в очередь на диске. auto=true — сработал сторож,
// а не пользователь: тогда нужны согласие и антиспам. Возвращает false,
// если отчёт отброшен.
func (r *autoReporter) enqueue(p autoReportPayload, auto bool) (bool, error) {
	if r.endpoint == "" {
		return false, errors.New("отправка отчётов не настроена в этой сборке")
	}
	now := r.now()
	r.mu.Lock()
	if auto {
		if !r.settings.Enabled {
			r.mu.Unlock()
			return false, nil
		}
		day := now.UTC().Format("2006-01-02")
		if r.settings.Day != day {
			r.settings.Day, r.settings.DayCount = day, 0
		}
		fp := reportFingerprint(p.Kind, p.Summary, p.Stack)
		if last, err := time.Parse(time.RFC3339, r.settings.Sent[fp]); err == nil && now.Sub(last) < autoReportRepeat {
			r.mu.Unlock()
			return false, nil
		}
		if r.settings.DayCount >= autoReportPerDay {
			r.mu.Unlock()
			return false, nil
		}
		r.settings.DayCount++
		if r.settings.Sent == nil {
			r.settings.Sent = map[string]string{}
		}
		for k, v := range r.settings.Sent {
			if t, err := time.Parse(time.RFC3339, v); err != nil || now.Sub(t) > 7*24*time.Hour {
				delete(r.settings.Sent, k)
			}
		}
		r.settings.Sent[fp] = now.UTC().Format(time.RFC3339)
		_ = r.saveLocked()
	}
	if p.EventID == "" {
		var id [16]byte
		_, _ = rand.Read(id[:])
		p.EventID = hex.EncodeToString(id[:])
	}
	p.Schema = 1
	p.Install = r.settings.Install
	r.mu.Unlock()

	p.At = now.UTC().Format(time.RFC3339)
	p.Version = reportVersion(appVersion)
	p.Build = currentBuild()
	p.Platform = runtime.GOOS + "/" + runtime.GOARCH
	p.Summary = scrubReportText(p.Summary, 400)
	p.Stack = scrubStack(p.Stack)
	if len(p.logLines) > 0 {
		p.Logs = scrubReportLines(p.logLines, reportLogLine, reportLogBytes)
	} else if p.Logs != "" {
		p.Logs = scrubReportLines(strings.Split(p.Logs, "\n"), reportLogLine, reportLogBytes)
	}

	b, err := json.Marshal(p)
	if err != nil {
		return false, err
	}
	if err := os.MkdirAll(r.outboxDir(), 0o700); err != nil {
		return false, err
	}
	prefix := "m-"
	if auto {
		prefix = "a-"
	}
	name := filepath.Join(r.outboxDir(), fmt.Sprintf("%s%d-%s.json", prefix, now.UnixNano(), p.Kind))
	if err := writeAtomic(name, b); err != nil {
		return false, err
	}
	r.trimOutbox()
	select {
	case r.wake <- struct{}{}:
	default:
	}
	return true, nil
}

// outbox — файлы очереди от старых к новым.
func (r *autoReporter) outbox() []string {
	files, _ := filepath.Glob(filepath.Join(r.outboxDir(), "*.json"))
	slices.SortFunc(files, func(a, b string) int {
		return strings.Compare(filepath.Base(a)[2:], filepath.Base(b)[2:])
	})
	return files
}

func (r *autoReporter) trimOutbox() {
	files := r.outbox()
	for len(files) > autoReportOutbox {
		_ = os.Remove(files[0])
		files = files[1:]
	}
}

var errReportRetry = errors.New("сервер отчётов недоступен, отчёт уйдёт позже")

// flush отправляет очередь по порядку. На сетевой ошибке, 429 и 5xx
// останавливается — повтор при следующем пробуждении.
func (r *autoReporter) flush(ctx context.Context) error {
	r.sendMu.Lock()
	defer r.sendMu.Unlock()
	for _, f := range r.outbox() {
		info, err := os.Stat(f)
		if err != nil {
			continue
		}
		auto := strings.HasPrefix(filepath.Base(f), "a-")
		if (auto && !r.state().Enabled) || r.now().Sub(info.ModTime()) > autoReportMaxAge {
			_ = os.Remove(f)
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		status, err := r.post(ctx, b)
		switch {
		case status == http.StatusUnauthorized:
			return errors.New("подпись отчёта отклонена: проверьте время или перепривяжите Telegram в настройках")
		case err != nil, status < 200, status >= 300 && status < 400, status == http.StatusTooManyRequests,
			status == http.StatusRequestTimeout, status >= 500:
			return errReportRetry
		case status >= 400:
			// Сервер отверг отчёт как некорректный: повтор не поможет.
			_ = os.Remove(f)
			return fmt.Errorf("сервер отчётов отклонил отчёт (HTTP %d)", status)
		default:
			_ = os.Remove(f)
		}
	}
	return nil
}

func (r *autoReporter) post(ctx context.Context, body []byte) (int, error) {
	targets := make([]string, 0, 1+len(r.fallbacks))
	if r.endpoint != "" {
		targets = append(targets, r.endpoint)
	}
	targets = append(targets, r.fallbacks...)

	var lastStatus int
	var lastErr error
	for _, ep := range targets {
		status, err := r.postTo(ctx, r.client, ep, body)
		if err == nil && status >= 200 && status < 300 {
			return status, nil
		}
		if err == nil && status >= 400 && status < 500 && status != http.StatusTooManyRequests && status != http.StatusRequestTimeout {
			return status, nil
		}
		lastStatus, lastErr = status, err
	}
	// Fallback through local reserve proxy if direct endpoints failed on transport error.
	if lastErr != nil && r.reserveClient != nil {
		for _, ep := range targets {
			status, err := r.postTo(ctx, r.reserveClient, ep, body)
			if err == nil && status >= 200 && status < 300 {
				return status, nil
			}
			if err == nil {
				lastStatus, lastErr = status, nil
			}
		}
	}
	return lastStatus, lastErr
}

func (r *autoReporter) postTo(ctx context.Context, client *http.Client, endpoint string, body []byte) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Evasion/"+safeVersion(appVersion))
	r.linkMu.Lock()
	token := r.link.Token
	r.linkMu.Unlock()
	if token != "" {
		req.Header.Set("X-Evasion-Signature", reportSignature(token, r.now(), body))
	}
	resp, err := noRedirect(client).Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	return resp.StatusCode, nil
}

func (r *autoReporter) loop(ctx context.Context) {
	ticker := time.NewTicker(autoReportInterval)
	defer ticker.Stop()
	for {
		_ = r.flush(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-r.wake:
		}
	}
}

func (r *autoReporter) takeCrash(path string) string {
	_, text := r.takeCrashOutputs(path, "", time.Time{})
	return text
}

func readCrashOutput(path string, after, now time.Time) (string, time.Time) {
	info, err := os.Stat(path)
	if err != nil || info.Size() == 0 || !info.ModTime().After(after) || now.Sub(info.ModTime()) > autoReportMaxAge {
		return "", time.Time{}
	}
	f, err := os.Open(path)
	if err != nil {
		return "", time.Time{}
	}
	defer f.Close()
	const limit = 256 << 10
	b, _ := io.ReadAll(io.LimitReader(f, limit))
	if len(b) == 0 {
		return "", time.Time{}
	}
	text := string(b)
	if info.Size() > limit && panicStack(strings.Split(text, "\n")) == "" {
		if _, err := f.Seek(-limit, io.SeekEnd); err == nil {
			tail, _ := io.ReadAll(io.LimitReader(f, limit))
			if _, rest, ok := strings.Cut(string(tail), "\n"); ok && panicStack(strings.Split(rest, "\n")) != "" {
				text = rest
			}
		}
	}
	return text, info.ModTime()
}

// stderr содержит полный вывод Windows runtime; файл SetCrashOutput может
// содержать только его часть. До начала этого сеанса — отдельное падение.
func (r *autoReporter) takeCrashOutputs(crashPath, stderrPath string, started time.Time) (older, latest string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	after, _ := time.Parse(time.RFC3339Nano, r.settings.CrashSeen)
	now := r.now()
	text, seen := readCrashOutput(crashPath, after, now)
	if stderrPath != "" {
		stderr, at := readCrashOutput(stderrPath, after, now)
		if !at.Before(started) && panicStack(strings.Split(stderr, "\n")) != "" {
			if started.IsZero() || seen.Before(started) {
				older = text
			} else if primary, fallback := appCrashStack(stderr), appCrashStack(text); !hasStackFrames(primary) && hasStackFrames(fallback) {
				if stackExceptionRe.MatchString(firstLine(primary)) {
					stderr = primary + "\n" + fallback
				} else {
					stderr = fallback
				}
			}
			text = stderr
			if at.After(seen) {
				seen = at
			}
		}
	}
	if text == "" {
		return "", ""
	}
	r.settings.CrashSeen = seen.UTC().Format(time.RFC3339Nano)
	_ = r.saveLocked()
	return older, text
}

type appCrash struct{ summary, stack string }

func hasStackFrames(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		if stackFileRe.MatchString(strings.TrimSpace(line)) {
			return true
		}
	}
	return false
}

func appCrashStack(text string) string {
	stack := panicStack(strings.Split(text, "\n"))
	head, tail, _ := strings.Cut(stack, "\n")
	const fatal = "fatal error:"
	msg := strings.TrimSpace(head)
	if !strings.HasPrefix(msg, fatal) {
		return stack
	}
	msg = strings.TrimSpace(strings.TrimPrefix(msg, fatal))
	if !strings.HasPrefix(msg, fatal) {
		return stack
	}
	for strings.HasPrefix(msg, fatal) {
		msg = strings.TrimSpace(strings.TrimPrefix(msg, fatal))
	}
	line, _, _ := strings.Cut(tail, "\n")
	if msg == "" && stackExceptionRe.MatchString(strings.TrimSpace(line)) {
		return tail
	}
	return strings.TrimSpace(fatal + " " + msg + "\n" + tail)
}

func (r *autoReporter) previousAppCrashes(dir string, unclean bool, started time.Time) []appCrash {
	path := filepath.Join(dir, "crash.previous.log")
	var older, latest string
	if unclean {
		older, latest = r.takeCrashOutputs(path, filepath.Join(dir, "stderr.previous.log"), started)
	} else {
		latest = r.takeCrash(path)
	}
	var crashes []appCrash
	for _, text := range []string{older, latest} {
		if text == "" {
			continue
		}
		stack := appCrashStack(text)
		if stack == "" {
			crashes = append(crashes, appCrash{"Аварийное завершение без строки panic", text})
		} else {
			crashes = append(crashes, appCrash{firstLine(stack), stack})
		}
	}
	return crashes
}

// --- Связка с приложением ---------------------------------------------------

func (a *App) startAutoReports(ctx context.Context) {
	a.reports = newAutoReporter(filepath.Join(dataDir(), "reports"), reportEndpoint)
	if a.reports.endpoint == "" {
		return
	}
	heartbeatCtx, cancel := context.WithCancel(ctx)
	a.stopHeartbeat = cancel
	go a.reports.heartbeatLoop(heartbeatCtx, heartbeatInterval)
	go a.reports.loop(ctx)
	go a.watchHealth(ctx)
	go func() {
		for _, crash := range a.reports.previousAppCrashes(dataDir(), a.previousUnclean, a.previousStart) {
			a.autoReport(reportKindAppCrash, crash.summary, crash.stack)
		}
	}()
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return line
}

// autoReport ставит автоматический отчёт в очередь (если пользователь
// согласился). Безопасно звать из любой горутины.
func (a *App) autoReport(kind, summary, stack string) {
	a.autoReportDetails(kind, summary, stack, nil)
}

// autoReportDetails — то же с пояснением в начале журнала (например, какие
// проверки не прошли). Журнал движка и Telegram прикладывается всегда: по
// нему и разбирают сбой.
func (a *App) autoReportDetails(kind, summary, stack string, head []string) {
	if a.reports == nil || !a.reports.state().Enabled {
		return
	}
	report := a.collectSafeReport()
	// Пояснение — в конце: при обрезке журнала по размеру сохраняются последние строки.
	lines := append(a.reportLogLines(), head...)
	_, _ = a.reports.enqueue(autoReportPayload{Kind: kind, Summary: summary, Stack: stack, Report: &report, logLines: lines}, true)
}

// reportLogLines — последние события движка и прокси Telegram.
func (a *App) reportLogLines() []string {
	format := func(l LogLine) string {
		at := l.At
		if t, err := time.Parse(time.RFC3339Nano, l.At); err == nil {
			at = t.Format("15:04:05")
		}
		return strings.TrimSpace(at + " " + l.Level + " " + l.Msg + " " + l.Attrs)
	}
	var out []string
	engine := a.engine.snapshot().Logs
	if len(engine) > 0 {
		out = append(out, "--- движок ---")
		for _, l := range engine[max(0, len(engine)-250):] {
			out = append(out, format(l))
		}
	}
	out = append(out, connDiagLines(dataDir())...)
	out = append(out, discordProxyLines(dataDir())...)
	if tg := a.GetTelegramState().Logs; len(tg) > 0 {
		out = append(out, "--- прокси Telegram ---")
		for _, l := range tg[max(0, len(tg)-60):] {
			out = append(out, format(l))
		}
	}
	return out
}

// engineCrashDetails достаёт из журнала движка текст паники и итоговую ошибку.
func (a *App) engineCrashDetails() (summary, stack string) {
	st := a.engine.snapshot()
	lines := make([]string, 0, len(st.Logs))
	for _, l := range st.Logs {
		if l.Level == "TEXT" {
			lines = append(lines, l.Msg)
		}
	}
	stack = panicStack(lines)
	summary = st.Error
	if stack != "" {
		summary = firstLine(stack)
	}
	return summary, stack
}

// Ошибки запуска, о которых разработчикам знать незачем: их причина понятна
// и пользователь видит, что делать.
var benignStartErrors = []string{
	"приложение закрывается",
	"дождитесь окончания подбора",
	"движок уже запущен",
	"нет прав администратора",
}

func (a *App) reportStartFailure(err error) {
	msg := err.Error()
	for _, b := range benignStartErrors {
		if strings.Contains(msg, b) {
			return
		}
	}
	a.autoReport(reportKindStartFailed, msg, "")
}

// --- Методы для интерфейса --------------------------------------------------

// GetErrorReports — доступна ли автоотправка и что выбрал пользователь.
func (a *App) GetErrorReports() ErrorReportsState {
	if a.reports == nil {
		return ErrorReportsState{}
	}
	return a.reports.state()
}

// SetErrorReports включает или выключает автоотправку и запоминает, что
// пользователь уже ответил на вопрос.
func (a *App) SetErrorReports(enabled bool) (ErrorReportsState, error) {
	if a.reports == nil {
		return ErrorReportsState{}, errors.New("отчёты недоступны")
	}
	if err := a.reports.setEnabled(enabled); err != nil {
		return a.reports.state(), fmt.Errorf("не удалось сохранить выбор: %w", err)
	}
	return a.reports.state(), nil
}

// SendErrorReport — кнопка «Отправить разработчикам» в «Диагностике».
// Отправляет отчёт без секретов сразу; если сервер недоступен, отчёт
// остаётся в очереди и уходит позже.
func (a *App) SendErrorReport() error {
	if a.reports == nil || a.reports.endpoint == "" {
		return errors.New("в этой сборке отправка отчётов не настроена")
	}
	a.refreshReportDiagnostics()
	report := a.collectSafeReport()
	st := a.engine.snapshot()
	if _, err := a.reports.enqueue(autoReportPayload{Kind: reportKindManual, Summary: st.Error, Report: &report, logLines: a.reportLogLines()}, false); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return a.reports.flush(ctx)
}

type connDiagSnapshot struct {
	Stats map[string]struct {
		Connections, OK, NoReply, Reset, ResetForged, Stalled int
	} `json:"stats"`
	Recent []struct {
		At                          time.Time
		SNI, Kind, Strategy, Detail string
	} `json:"recent"`
}

func readConnDiag(dir string) (connDiagSnapshot, bool) {
	var snap connDiagSnapshot
	data, err := os.ReadFile(filepath.Join(dir, "state", "conndiag.json"))
	if err != nil || json.Unmarshal(data, &snap) != nil {
		return snap, false
	}
	return snap, true
}

// liveCounts — счётчики живых соединений по сервисам из диагностики движка;
// nil, если её нет.
func liveCounts(dir string) map[string]liveCount {
	snap, ok := readConnDiag(dir)
	if !ok {
		return nil
	}
	out := make(map[string]liveCount, len(snap.Stats))
	for name, st := range snap.Stats {
		out[name] = liveCount{Connections: st.Connections, OK: st.OK, Failed: st.NoReply + st.Reset + st.Stalled}
	}
	return out
}

// connDiagLines — сводка диагностики соединений движка (state/conndiag.json):
// по каждому сервису сколько подключений прошло, сколько осталось без ответа,
// сколько сбросил провайдер, и последние срывы с подробностями.
func connDiagLines(dir string) []string {
	snap, ok := readConnDiag(dir)
	if !ok {
		return nil
	}
	out := []string{"--- диагностика соединений ---"}
	names := make([]string, 0, len(snap.Stats))
	for name := range snap.Stats {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		st := snap.Stats[name]
		out = append(out, fmt.Sprintf("%s: подключений %d, удачно %d, без ответа %d, сброс %d (провайдером %d), зависло %d",
			name, st.Connections, st.OK, st.NoReply, st.Reset, st.ResetForged, st.Stalled))
	}
	for _, e := range snap.Recent[max(0, len(snap.Recent)-15):] {
		out = append(out, strings.TrimSpace(e.At.Local().Format("15:04:05")+" "+e.Kind+" "+e.SNI+" "+e.Strategy+" "+e.Detail))
	}
	return out
}

type discordProxyFile struct {
	At    time.Time
	Hosts []struct {
		Host                                   string
		Connections, Active, Unreplied, Silent int
		Replied, Down                          int64
	}
}

// readDiscordProxyFile — последняя сводка локального прокси Discord
// (state/discord-proxy.json). Файл переживает перезапуск движка, так что
// отчёт сразу после перезапуска показывает прошлый запуск с его временем.
func readDiscordProxyFile(dir string) (discordProxyFile, bool) {
	var snap discordProxyFile
	data, err := os.ReadFile(filepath.Join(dir, "state", "discord-proxy.json"))
	return snap, err == nil && json.Unmarshal(data, &snap) == nil
}

// discordProxyLines — сколько соединений клиента Discord к каждому узлу
// остались без ответа. Шлюз событий и API — первыми.
func discordProxyLines(dir string) []string {
	snap, ok := readDiscordProxyFile(dir)
	if !ok {
		return nil
	}
	rank := func(host string) int {
		switch host {
		case "gateway.discord.gg":
			return 0
		case "discord.com":
			return 1
		}
		return 2
	}
	sort.SliceStable(snap.Hosts, func(i, j int) bool {
		a, b := snap.Hosts[i], snap.Hosts[j]
		if rank(a.Host) != rank(b.Host) {
			return rank(a.Host) < rank(b.Host)
		}
		return a.Connections > b.Connections
	})
	out := []string{"--- прокси Discord (на " + snap.At.Local().Format("02.01 15:04:05") + ") ---"}
	if len(snap.Hosts) == 0 {
		out = append(out, "соединений клиента не было")
	}
	for _, h := range snap.Hosts[:min(len(snap.Hosts), 10)] {
		out = append(out, fmt.Sprintf("%s: соединений %d, открыто %d, ответил %d, без ответа %d (на отправленные данные %d), получено %d КБ",
			h.Host, h.Connections, h.Active, h.Replied, h.Unreplied, h.Silent, h.Down/1024))
	}
	return out
}

// discordProxyFileStats — счётчики шлюза и API для поля discordProxy, когда
// движок после перезапуска их ещё не прислал.
func discordProxyFileStats(dir string) *reportDiscordProxy {
	snap, ok := readDiscordProxyFile(dir)
	if !ok {
		return nil
	}
	rows := make([]any, 0, len(snap.Hosts))
	for _, h := range snap.Hosts {
		rows = append(rows, map[string]any{"host": h.Host, "connections": float64(h.Connections), "replied": float64(h.Replied), "unreplied": float64(h.Unreplied)})
	}
	return readDiscordProxyStats(snap.At.UTC().Format(time.RFC3339), rows)
}
