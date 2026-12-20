package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type relayStub struct {
	mu     sync.Mutex
	status int
	got    []autoReportPayload
}

func newTestReporter(t *testing.T) (*autoReporter, *relayStub) {
	t.Helper()
	stub := &relayStub{status: http.StatusAccepted}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var p autoReportPayload
		_ = json.Unmarshal(b, &p)
		stub.mu.Lock()
		defer stub.mu.Unlock()
		if stub.status/100 == 2 {
			stub.got = append(stub.got, p)
		}
		w.WriteHeader(stub.status)
	}))
	t.Cleanup(srv.Close)
	r := newAutoReporter(t.TempDir(), srv.URL+"/v1/report")
	r.client = srv.Client()
	return r, stub
}

func TestAutoReportEndpointMustBeHTTPS(t *testing.T) {
	for _, bad := range []string{"", "http://x.example/v1/report", "https://user:pw@x.example/", "ftp://x"} {
		if r := newAutoReporter(t.TempDir(), bad); r.state().Available {
			t.Errorf("%q не должен включать отправку", bad)
		}
	}
	r := newAutoReporter(t.TempDir(), "https://reports.example.com/v1/report")
	if st := r.state(); !st.Available || st.Enabled || st.Asked {
		t.Fatalf("по умолчанию отправка доступна, но выключена до ответа пользователя: %+v", st)
	}
	if len(r.settings.Install) != 16 {
		t.Fatalf("нет идентификатора установки: %q", r.settings.Install)
	}
}

func TestAutoReportNeedsConsent(t *testing.T) {
	r, _ := newTestReporter(t)
	if ok, _ := r.enqueue(autoReportPayload{Kind: reportKindEngineCrash, Summary: "x"}, true); ok {
		t.Fatal("без согласия автоматический отчёт не должен ставиться в очередь")
	}
	if ok, err := r.enqueue(autoReportPayload{Kind: reportKindManual}, false); !ok || err != nil {
		t.Fatalf("ручная отправка не требует согласия: %v %v", ok, err)
	}
}

func TestAnonymousReportRedirectDoesNotSendOrDropReport(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/v1/report" {
			t.Error("followed a redirect with an anonymous report")
			return
		}
		http.Redirect(w, req, "/other", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	r := newAutoReporter(t.TempDir(), srv.URL+"/v1/report")
	r.client = srv.Client()
	if _, err := r.enqueue(autoReportPayload{Kind: reportKindManual}, false); err != nil {
		t.Fatal(err)
	}
	if err := r.flush(t.Context()); err != errReportRetry || len(r.outbox()) != 1 {
		t.Fatalf("redirect should leave the report queued: %v", err)
	}
}

func TestAutoReportThrottle(t *testing.T) {
	r, _ := newTestReporter(t)
	now := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return now }
	_ = r.setEnabled(true)
	p := autoReportPayload{Kind: reportKindEngineCrash, Summary: "движок завершился: exit status 2"}
	if ok, _ := r.enqueue(p, true); !ok {
		t.Fatal("первый отчёт должен пройти")
	}
	p.Summary = "движок завершился: exit status 3" // числа не делают ошибку новой
	if ok, _ := r.enqueue(p, true); ok {
		t.Fatal("повтор той же ошибки должен быть отброшен")
	}
	now = now.Add(autoReportRepeat + time.Minute)
	if ok, _ := r.enqueue(p, true); !ok {
		t.Fatal("после паузы повтор допустим")
	}
	for i := 0; i < autoReportPerDay; i++ {
		_, _ = r.enqueue(autoReportPayload{Kind: reportKindStartFailed, Summary: strings.Repeat("ошибка ", i+1)}, true)
	}
	if r.settings.DayCount != autoReportPerDay {
		t.Fatalf("суточный предел не соблюдён: %d", r.settings.DayCount)
	}
	if len(r.outbox()) > autoReportOutbox {
		t.Fatalf("очередь больше предела: %d", len(r.outbox()))
	}
}

func TestAutoReportFlush(t *testing.T) {
	r, stub := newTestReporter(t)
	_ = r.setEnabled(true)
	_, _ = r.enqueue(autoReportPayload{Kind: reportKindEngineCrash, Summary: "dial tcp 162.159.135.232:443 discord.com via nas.home.example.org C:\\Users\\Ivan\\x"}, true)

	stub.status = http.StatusServiceUnavailable
	if err := r.flush(context.Background()); err != errReportRetry {
		t.Fatalf("503 — повторить позже, получено %v", err)
	}
	if len(r.outbox()) != 1 {
		t.Fatal("неотправленный отчёт должен остаться в очереди")
	}

	stub.status = http.StatusAccepted
	if err := r.flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(r.outbox()) != 0 || len(stub.got) != 1 {
		t.Fatalf("отчёт не ушёл: outbox=%d got=%d", len(r.outbox()), len(stub.got))
	}
	got := stub.got[0]
	if got.Schema != 1 || got.Install != r.settings.Install || got.Platform == "" || got.Version == "" {
		t.Fatalf("неполный конверт: %+v", got)
	}
	for _, leak := range []string{"162.159", "example.org", "Ivan"} {
		if strings.Contains(got.Summary, leak) {
			t.Fatalf("утечка %q: %q", leak, got.Summary)
		}
	}
	if !strings.Contains(got.Summary, "discord.com") {
		t.Fatalf("домен сервиса обхода нужен для разбора: %q", got.Summary)
	}

	stub.status = http.StatusBadRequest
	_, _ = r.enqueue(autoReportPayload{Kind: reportKindManual}, false)
	if err := r.flush(context.Background()); err == nil || len(r.outbox()) != 0 {
		t.Fatal("отвергнутый сервером отчёт удаляется, ошибка сообщается")
	}
}

func TestAutoReportOptOutDropsQueue(t *testing.T) {
	r, stub := newTestReporter(t)
	_ = r.setEnabled(true)
	stub.status = http.StatusServiceUnavailable
	_, _ = r.enqueue(autoReportPayload{Kind: reportKindEngineCrash, Summary: "a"}, true)
	_, _ = r.enqueue(autoReportPayload{Kind: reportKindManual}, false)
	_ = r.setEnabled(false)
	files := r.outbox()
	if len(files) != 1 || !strings.HasPrefix(filepath.Base(files[0]), "m-") {
		t.Fatalf("после отказа остаётся только ручной отчёт: %v", files)
	}
	if st := r.state(); st.Enabled || !st.Asked {
		t.Fatalf("выбор не запомнен: %+v", st)
	}
}

func TestTakeCrashOnce(t *testing.T) {
	r, _ := newTestReporter(t)
	path := filepath.Join(t.TempDir(), "crash.previous.log")
	if err := os.WriteFile(path, []byte("panic: boom\n\ngoroutine 1 [running]:\nmain.main()\n\tC:/src/evasion/ui/main.go:10 +0x1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if text := r.takeCrash(path); !strings.Contains(text, "panic: boom") {
		t.Fatalf("падение не прочитано: %q", text)
	}
	if text := r.takeCrash(path); text != "" {
		t.Fatal("одно и то же падение не отправляется дважды")
	}
}

func TestScrubStack(t *testing.T) {
	// Строки журнала движка приходят без ведущих табов (consumeLogLine делает TrimSpace).
	logLines := []string{
		"evasion run: старт",
		"panic: dial 10.1.2.3:443: refused",
		"",
		"goroutine 7 [running]:",
		"github.com/fitting-1c/evasion/internal/proxy.(*Server).handle(0xc000010000, {0x1, 0x2})",
		"github.com/fitting-1c/evasion/internal/proxy/handle.go:88 +0x1a5",
		"created by github.com/fitting-1c/evasion/internal/proxy.(*Server).Serve in goroutine 1",
		"C:/Users/Ivan/src/evasion/internal/proxy/server.go:40 +0x5d",
		"secret line with token",
	}
	got := scrubStack(panicStack(logLines))
	want := "panic: dial <ip>: refused\ngoroutine 7 [running]:\ngithub.com/fitting-1c/evasion/internal/proxy.(*Server).handle(...)\n\tgithub.com/fitting-1c/evasion/internal/proxy/handle.go:88\ncreated by github.com/fitting-1c/evasion/internal/proxy.(*Server).Serve in goroutine 1\n\tevasion/internal/proxy/server.go:40"
	if got != want {
		t.Fatalf("стек:\n%s\nожидалось:\n%s", got, want)
	}
	if panicStack([]string{"обычная ошибка"}) != "" {
		t.Fatal("без паники стека нет")
	}
}

func TestScrubWindowsException(t *testing.T) {
	crash := "Exception 0xc0000005 0x0 0x18 0x7ffb1c2d3e4f\nPC=0x7ffb1c2d3e4f\n\n" +
		"syscall.SyscallN(0x7ffb1c2d0000, {0xc000123456, 0x3, 0x3})\n" +
		"\t/usr/local/go/src/runtime/syscall_windows.go:519 +0xd8 fp=0xc00012fe10 sp=0xc00012fd88 pc=0x7ff6a1234567\n" +
		"main.trayCall(0xc000010000, {0x1, 0x2}, {0xc000123456, 0x3, 0x3})\n" +
		"\tC:/Users/Ivan/src/evasion/ui/tray_popup_windows.go:94 +0x7d fp=0xc00012fe80 sp=0xc00012fe10 pc=0x7ff6a1239abc\n" +
		"goroutine 1 gp=0xc000002380 m=0 mp=0x7ff6a1b2c3d0 [syscall, locked to thread]:\n" +
		"rax     0x0\nrip     0x7ffb1c2d3e4f\n"
	stack := panicStack(strings.Split(crash, "\n"))
	got := scrubStack(stack)
	want := "Exception 0xc0000005 0x0 0x18 0x7ffb1c2d3e4f\nPC=0x7ffb1c2d3e4f\nsyscall.SyscallN(...)\n\truntime/syscall_windows.go:519\nmain.trayCall(...)\n\tevasion/ui/tray_popup_windows.go:94\ngoroutine 1 gp=0xc000002380 m=0 mp=0x7ff6a1b2c3d0 [syscall, locked to thread]:"
	if got != want {
		t.Fatalf("стек:\n%s\nожидалось:\n%s", got, want)
	}
	if a, b := reportFingerprint(reportKindAppCrash, "", got), reportFingerprint(reportKindAppCrash, "", strings.Replace(got, "0xc0000005", "0xc0000374", 1)); a == b {
		t.Fatal("разные коды исключения дают один отпечаток")
	}
	summary := firstLine(got)
	if reportFingerprint(reportKindEngineCrash, summary, got) != reportFingerprint(reportKindEngineCrash, strings.ReplaceAll(summary, "7ffb1c2d3e4f", "7ffa0b0c0d0e"), got) {
		t.Fatal("адрес исключения меняет отпечаток")
	}
}

func TestTakeCrashSkipsOlder(t *testing.T) {
	r, _ := newTestReporter(t)
	dir := t.TempDir()
	older, newer := filepath.Join(dir, "crash.previous.log"), filepath.Join(dir, "stderr.previous.log")
	for _, p := range []string{older, newer} {
		if err := os.WriteFile(p, []byte("panic: boom\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	at := r.now().Add(-time.Hour)
	_ = os.Chtimes(older, at, at)
	if r.takeCrash(newer) == "" {
		t.Fatal("новое падение не прочитано")
	}
	if r.takeCrash(older) != "" {
		t.Fatal("старое падение отправлено повторно")
	}
}

func TestPreviousAppCrashUsesRuntimeStderr(t *testing.T) {
	const fatal = "fatal error: unexpected signal during runtime execution"
	const signal = "[signal 0xc0000005 code=0x0 addr=0x18 pc=0x7ffb1c2d3e4f]"
	const trace = fatal + "\n" + signal + "\n\nruntime stack:\nruntime.sigpanic()\n" +
		"\tC:/Users/Ivan/src/go/runtime/signal_windows.go:379 +0xd8 fp=0x20 sp=0x10 pc=0x40\n"
	for _, tc := range []struct {
		name, stderr string
		unclean      bool
		wantStack    string
	}{
		{"prefer full runtime trace", "ordinary startup warning\n" + trace, true,
			fatal + "\n" + signal + "\nruntime stack:\nruntime.sigpanic(...)\n\truntime/signal_windows.go:379"},
		{"unrelated stderr", "ordinary startup warning\n", true, fatal},
		{"clean session stderr", trace, false, fatal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := newTestReporter(t)
			dir := t.TempDir()
			stderr := filepath.Join(dir, "stderr.previous.log")
			if err := os.WriteFile(stderr, []byte(tc.stderr), 0o600); err != nil {
				t.Fatal(err)
			}
			if at := r.now().Add(-time.Minute); os.Chtimes(stderr, at, at) != nil {
				t.Fatal("could not set stderr timestamp")
			}
			crash := filepath.Join(dir, "crash.previous.log")
			if err := os.WriteFile(crash, []byte(fatal+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			started := r.now().Add(-2 * time.Minute)
			crashes := r.previousAppCrashes(dir, tc.unclean, started)
			if len(crashes) != 1 {
				t.Fatalf("got %d crashes, want 1", len(crashes))
			}
			summary, stack := crashes[0].summary, crashes[0].stack
			if got := scrubStack(stack); summary != fatal || got != tc.wantStack {
				t.Fatalf("summary=%q, stack=%q; want stack=%q", summary, got, tc.wantStack)
			}
			if crashes := r.previousAppCrashes(dir, true, started); len(crashes) != 0 {
				t.Fatalf("crash reported again: %+v", crashes)
			}
		})
	}
}

func TestPreviousAppCrashKeepsExceptionAndFallbackFrames(t *testing.T) {
	r, _ := newTestReporter(t)
	dir := t.TempDir()
	started := r.now().Add(-time.Minute)
	const exception = "Exception 0x80000003 0x0 0x0 0x7ff64b93e301"
	const pc = "PC=0x7ff64b93e301"
	stderr := strings.Repeat("ordinary startup warning\n", 12_000) +
		strings.Repeat("fatal error: ", 40) + "\n" + exception + "\n" + pc + "\n"
	crash := "fatal error: fallback\nruntime stack:\nruntime.sigpanic()\n\t/usr/local/go/src/runtime/signal_windows.go:379 +0xd8\n"
	for name, text := range map[string]string{"stderr.previous.log": stderr, "crash.previous.log": crash} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	crashes := r.previousAppCrashes(dir, true, started)
	if len(crashes) != 1 || crashes[0].summary != exception {
		t.Fatalf("want Windows exception as summary; got %+v", crashes)
	}
	want := exception + "\n" + pc + "\nfatal error: fallback\nruntime stack:\nruntime.sigpanic(...)\n\truntime/signal_windows.go:379"
	if got := scrubStack(crashes[0].stack); got != want {
		t.Fatalf("stack = %q; want %q", got, want)
	}
}

func TestAppCrashStackRetainsFatalMessage(t *testing.T) {
	raw := strings.Repeat("fatal error: ", 40) + "unexpected signal during runtime execution\n"
	if got := appCrashStack(raw); got != "fatal error: unexpected signal during runtime execution" {
		t.Fatalf("unexpected crash stack: %q", got)
	}
}

func TestPreviousAppCrashPreservesOlderUnreadCrash(t *testing.T) {
	r, _ := newTestReporter(t)
	dir := t.TempDir()
	const olderText = "panic: older unread crash"
	const newerText = "Exception 0xc0000005 0x0 0x18 0x7ffb1c2d3e4f"
	older := filepath.Join(dir, "crash.previous.log")
	newer := filepath.Join(dir, "stderr.previous.log")
	if err := os.WriteFile(older, []byte(olderText+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if at := r.now().Add(-2 * time.Minute); os.Chtimes(older, at, at) != nil {
		t.Fatal("could not date the older crash log")
	}
	if err := os.WriteFile(newer, []byte(newerText+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	started := r.now().Add(-time.Minute)
	if crashes := r.previousAppCrashes(dir, true, started); len(crashes) != 2 ||
		crashes[0].summary != olderText || crashes[1].summary != newerText {
		t.Fatalf("want both crashes, older first; got %+v", crashes)
	}
	if crashes := r.previousAppCrashes(dir, true, started); len(crashes) != 0 {
		t.Fatalf("crashes reported again: %+v", crashes)
	}
}
