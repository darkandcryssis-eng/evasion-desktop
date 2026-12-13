package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fitting-1c/evasion-ui/internal/netcheck"
	"github.com/fitting-1c/evasion-ui/internal/tgproxy"
)

func TestReportDiscordTCPIncludesOnlyBoundedScrubbedPacketRows(t *testing.T) {
	var engine engineManager
	engine.consumeLogLine(`{"msg":"unrelated","level":"INFO","host":"example.org"}`)
	for range 24 {
		engine.consumeLogLine(`{"msg":"Discord TCP: диагностический снимок","level":"INFO","host":"discord.com","src":"192.168.2.6","port":50002,"engine":"applied","hello_if":"12/2","secret":"https://example.org/my-secret"}`)
	}
	got := reportDiscordTCP(engine.logHistory())
	if len(got) != 20 {
		t.Fatalf("got %d packet rows, want 20", len(got))
	}
	for _, row := range got {
		for _, want := range []string{"host=discord.com", "src=<ip>", "hello_if=12/2", "engine=applied", "secret=<url>"} {
			if !strings.Contains(row, want) {
				t.Errorf("missing %q in %q", want, row)
			}
		}
		if strings.Contains(row, "192.168.2.6") || strings.Contains(row, "example.org") || strings.Contains(row, "my-secret") {
			t.Errorf("sensitive packet row: %q", row)
		}
	}
}

func TestLiveAppServiceReport(t *testing.T) {
	if os.Getenv("EVASION_SERVICES_LIVE") != "1" {
		t.Skip("opt-in public diagnostics")
	}
	a := NewApp()
	a.ctx = context.Background()
	results, err := a.RunServiceDiagnostics()
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 4 {
		t.Fatalf("got %d service results", len(results))
	}
	for _, result := range results {
		t.Logf("%s: %s", result.ID, result.Summary)
	}
	if path := os.Getenv("EVASION_REPORT_PATH"); path != "" {
		if err := writeReport(path, buildSafeReport("stopped", a.GetTelegramState(), results, a.GetTelegramRoutes())); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReportNeverCopiesSensitiveText(t *testing.T) {
	secret := "PRIVATE-TOKEN-42"
	r := buildSafeReport(secret, TelegramState{Link: "tg://proxy?secret=" + secret, Address: secret, Error: secret, Route: secret, Logs: []LogLine{{Msg: secret, Attrs: secret}}, Speeds: []SpeedSample{{At: secret, Up: 2, Down: 3}}}, []ServiceDiagnostic{{ID: "telegram", Name: secret, Summary: secret, Advice: secret, CheckedAt: secret, Status: secret, Steps: []ServiceStep{{ID: secret, Code: secret, Detail: secret, Advice: secret}}}}, []TelegramRoute{{ID: secret, Host: secret, Kind: secret, Status: secret, CheckedAt: secret}})
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{secret, "tg://", "secret=", "logs", "configPath", "address", "link"} {
		if strings.Contains(string(b), value) {
			t.Fatalf("report contains %q", value)
		}
	}
}

func TestReportPreservesUsefulAllowlistedData(t *testing.T) {
	stamp := "2026-11-11T12:30:00Z"
	r := buildSafeReport("running", TelegramState{BytesDown: 4096}, []ServiceDiagnostic{{ID: "discord-api", Status: "fail", CheckedAt: stamp, Steps: []ServiceStep{{ID: "https", Status: "fail", Code: "http_403", MS: 82}}}}, []TelegramRoute{{Kind: "Резерв WSS", Status: "verified", LatencyMS: 123}})
	if r.EnginePhase != "running" || r.Telegram.BytesDown != 4096 || r.Services[0].Steps[0].Code != "http_403" || r.Routes[0].LatencyMS != 123 {
		t.Fatal("diagnostic data lost")
	}
	path := filepath.Join(t.TempDir(), "report.json")
	if err := writeReport(path, r); err != nil {
		t.Fatal(err)
	}
	if err := writeReport(path, r); err != nil {
		t.Fatal("replace report:", err)
	}
	b, err := os.ReadFile(path)
	if err != nil || !json.Valid(b) {
		t.Fatal("invalid report", err)
	}
}

func TestReportPreservesInstagramProbeSteps(t *testing.T) {
	const stamp = "2026-12-01T13:03:36Z"
	r := buildSafeReport("running", TelegramState{}, []ServiceDiagnostic{{
		ID: netcheck.InstagramWeb.ID, Status: "fail", CheckedAt: stamp,
		Steps: []ServiceStep{
			{ID: "dns", Status: "ok", Code: "dns_ok", MS: 3},
			{ID: "tcp", Status: "ok", Code: "tcp_ok", MS: 49},
			{ID: "tls", Status: "fail", Code: "tls_error", MS: 52},
		},
	}}, nil)
	want := []reportStep{
		{Stage: "dns", Status: "ok", Code: "dns_ok", MS: 3},
		{Stage: "tcp", Status: "ok", Code: "tcp_ok", MS: 49},
		{Stage: "tls", Status: "fail", Code: "tls_error", MS: 52},
	}
	if len(r.Services) != 1 {
		t.Fatalf("want one Instagram probe, got %+v", r.Services)
	}
	got := r.Services[0]
	if got.Service != "instagram-web" || got.Status != "fail" || got.CheckedAt != stamp || !slices.Equal(got.Steps, want) {
		t.Fatalf("incorrect Instagram probe: %+v", got)
	}
}

func TestReportPreservesMediaDeliveryWithoutRouteAddresses(t *testing.T) {
	r := buildSafeReport("running", TelegramState{Disconnects: []TelegramDisconnect{
		{DC: 2, Media: true, Stage: "relay_read", Transport: "relay_ws", BytesDown: 8192},
	}}, nil, routeViews([]tgproxy.RouteStatus{
		{ID: "private-host", Host: "private-host", DC: 2, Media: true, DownBPS: 524288, Kind: "Резерв WS · медиа"},
	}))
	if route := r.Routes[0]; route.DC != 2 || !route.Media || route.DownBPS != 524288 || route.Transport != "Резерв WS" {
		t.Fatalf("lost media route data: %+v", route)
	}
	if r.Telegram.Disconnects[0].BytesDown != 8192 {
		t.Fatal("lost disconnect delivery bytes")
	}
	b, err := json.Marshal(r)
	if err != nil || strings.Contains(string(b), "private-host") {
		t.Fatalf("unsafe diagnostic report: err=%v", err)
	}
}

func TestReportIncludesOnlySafeInstagramRoute(t *testing.T) {
	for _, route := range []string{netcheck.RouteEvasionProxy, "127.0.0.1:17657"} {
		r := buildSafeReport("running", TelegramState{}, []ServiceDiagnostic{serviceView(netcheck.Result{
			ID: netcheck.InstagramWeb.ID, Route: route, Status: "fail",
			Steps: []netcheck.Step{{ID: "proxy", Status: "fail", Code: "proxy_timeout"}},
		})}, nil)
		want := netcheck.RouteUnknown
		if route == netcheck.RouteEvasionProxy {
			want = route
		}
		if got := r.Services[0]; got.Route != want || got.Steps[0].Stage != "proxy" || got.Steps[0].Code != "proxy_timeout" {
			t.Fatalf("incorrect route or stage: %+v", got)
		}
	}
	r := buildSafeReport("running", TelegramState{}, []ServiceDiagnostic{serviceView(netcheck.Result{
		ID: netcheck.InstagramWeb.ID, Route: netcheck.RouteDirect, ConfiguredRoute: netcheck.RouteSystemProxy,
	})}, nil)
	if got := r.Services[0]; got.Route != netcheck.RouteDirect || got.ConfiguredRoute != netcheck.RouteSystemProxy {
		t.Fatalf("browser configuration and probe route conflated: %+v", got)
	}
}

func TestReadMetaReserveReport(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "meta-reserve.json"), []byte(`{"pid":123,"state":"tunnel_failed","stalls":9,"threshold":3,"windowSec":300,"reason":"dial 192.0.2.1","retryAt":"2026-12-13T15:00:00Z"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if got := readMetaReserveReport(dir, 456); got != nil {
		t.Fatalf("read another process's state: %+v", got)
	}
	if got := readMetaReserveReport(dir, 123); got == nil || got.State != "tunnel_failed" || got.Stalls != 3 || got.Reason != "" || got.RetryAt != "2026-12-13T15:00:00Z" {
		t.Fatalf("unexpected sanitized reserve state: %+v", got)
	}
}

func TestReportIncludesSafeInstagramCONNECTFailures(t *testing.T) {
	r := buildSafeReport("running", TelegramState{}, []ServiceDiagnostic{serviceView(netcheck.Result{
		ID: netcheck.InstagramWeb.ID, Route: netcheck.RouteEvasionProxy, Status: "fail",
		Steps: []netcheck.Step{
			{ID: "proxy", Status: "fail", Code: "proxy_refused", HTTPStatus: 502, Detail: "private-host.example"},
			{ID: "proxy", Status: "fail", Code: "proxy_eof"},
			{ID: "proxy", Status: "fail", Code: "proxy_timeout"},
			{ID: "proxy", Status: "fail", Code: "private-host.example", HTTPStatus: 999},
		},
	})}, nil)
	if got := r.Services[0].Steps; !slices.Equal(got, []reportStep{
		{Stage: "proxy", Status: "fail", Code: "proxy_refused", HTTPStatus: 502},
		{Stage: "proxy", Status: "fail", Code: "proxy_eof"},
		{Stage: "proxy", Status: "fail", Code: "proxy_timeout"},
		{Stage: "proxy", Status: "fail", Code: "unknown"},
	}) {
		t.Fatalf("unexpected safe CONNECT steps: %+v", got)
	}
	data, err := json.Marshal(r)
	if err != nil || strings.Contains(string(data), "private-host") {
		t.Fatalf("private CONNECT detail leaked: %s, %v", data, err)
	}
}

func TestReportIncludesSafeThreadsBrowserRoute(t *testing.T) {
	r := buildSafeReport("running", TelegramState{}, []ServiceDiagnostic{serviceView(netcheck.Result{
		ID: netcheck.ThreadsWeb.ID, Route: netcheck.RouteEvasionProxy, Status: "fail",
		Steps: []netcheck.Step{{ID: "proxy", Status: "fail", Code: "proxy_refused", HTTPStatus: 502}},
	})}, nil)
	if len(r.Services) != 1 || r.Services[0].Service != "threads-web" || r.Services[0].Route != netcheck.RouteEvasionProxy ||
		!slices.Equal(r.Services[0].Steps, []reportStep{{Stage: "proxy", Status: "fail", Code: "proxy_refused", HTTPStatus: 502}}) {
		t.Fatalf("unexpected Threads diagnostics: %+v", r.Services)
	}
}

func TestReportIncludesBothDiscordProbesAndSafeProxyCounts(t *testing.T) {
	a := NewApp()
	a.serviceResults = []ServiceDiagnostic{{ID: netcheck.DiscordAPI.ID, Status: "fail", Steps: []ServiceStep{
		{ID: "dns", Status: "ok", Code: "dns_ok", MS: 4},
		{ID: "tcp", Status: "ok", Code: "tcp_ok", MS: 25},
		{ID: "tls", Status: "fail", Code: "tls_timeout", MS: 11971},
	}}}
	a.discordClientResult = ServiceDiagnostic{ID: discordClientDiagnostic, Route: netcheck.RouteEvasionProxy, Status: "ok", Steps: []ServiceStep{
		{ID: "route", Status: "ok", Code: "route_ok"},
		{ID: "tcp", Status: "ok", Code: "tcp_ok", MS: 1},
		{ID: "proxy", Status: "ok", Code: "proxy_ok", HTTPStatus: 200},
		{ID: "tls", Status: "ok", Code: "tls_ok", MS: 45},
		{ID: "https", Status: "ok", Code: "https_ok", HTTPStatus: 200, Detail: "private-detail", MS: 95},
	}}
	a.engine.consumeLogLine(`{"time":"2026-12-01T17:56:00Z","msg":"discord_proxy_diagnostics","hosts":[{"host":"discord.com","connections":5,"replied":2,"unreplied":2},{"host":"gateway.discord.gg","connections":2,"replied":1,"unreplied":1},{"host":"private-host","connections":4,"replied":4}]}`)
	report := a.collectSafeReport()
	if s := report.Services; len(s) != 2 || s[0].Route != netcheck.RouteDirect || s[0].Steps[2].Code != "tls_timeout" ||
		s[1].Service != discordClientDiagnostic || s[1].Route != netcheck.RouteEvasionProxy || s[1].Steps[2].HTTPStatus != 200 ||
		s[1].Steps[4].HTTPStatus != 200 || s[1].Steps[4].MS != 95 {
		t.Fatalf("Discord service reports: %+v", s)
	}
	stats := report.DiscordProxy
	if stats == nil || stats.At != "2026-12-01T17:56:00Z" || !slices.Equal(stats.Hosts, []reportDiscordProxyHost{
		{"discord.com", 5, 2, 2}, {"gateway.discord.gg", 2, 1, 1},
	}) {
		t.Fatalf("Discord proxy counts: %+v", stats)
	}
	data, err := json.Marshal(report)
	if err != nil || strings.Contains(string(data), "private-") {
		t.Fatalf("Discord report retained private text: %s, %v", data, err)
	}
}

func TestReportKeepsDiscordSystemAndUnavailableRoutes(t *testing.T) {
	for _, tc := range []struct{ route, code string }{
		{netcheck.RouteSystemProxy, "proxy_ok"},
		{netcheck.RouteUnknown, "discord_not_running"},
		{netcheck.RouteUnknown, "discord_unsupported"},
	} {
		r := buildSafeReport("running", TelegramState{}, []ServiceDiagnostic{
			{ID: discordClientDiagnostic, Route: tc.route, Steps: []ServiceStep{{ID: "route", Code: tc.code}}},
		}, nil)
		got := r.Services[0]
		if got.Route != tc.route || got.Steps[0].Code != tc.code {
			t.Fatalf("route or reason was sanitized: %+v", got)
		}
	}
}

func TestReportKeepsRecentDisconnectsAndSafeRecoveryReason(t *testing.T) {
	disconnects := make([]TelegramDisconnect, 51)
	disconnects[0].DC = 5
	disconnects[1].RecoveryFailure = "private-detail"
	disconnects[50] = TelegramDisconnect{DC: 2, RecoveryFailure: "partial_frame"}
	r := buildSafeReport("running", TelegramState{Disconnects: disconnects}, nil, nil)
	got := r.Telegram.Disconnects
	if len(got) != 50 || got[0].DC == 5 || got[0].RecoveryFailure != "" ||
		got[49].DC != 2 || got[49].RecoveryFailure != "partial_frame" {
		t.Fatalf("incorrect disconnect selection or sanitization: count=%d first=%+v last=%+v", len(got), got[0], got[len(got)-1])
	}
	if safeBuild("419EBC68ED30") != "419ebc68ed30" || safeBuild("private-data") != "" {
		t.Fatal("report build ID was not sanitized")
	}
}

func TestGameReportPreservesObservationAndSanitizesStage(t *testing.T) {
	v := GameFilterView{Adaptive: GameAdaptiveState{Stage: "balanced", Helping: 1, Responsive: 2}}
	r := safeGameReport(v)
	if r.Observation.Stage != "balanced" || r.Observation.Helping != 1 || r.Observation.Responsive != 2 {
		t.Fatal(r)
	}
	v.Adaptive = GameAdaptiveState{Stage: "PRIVATE-TOKEN", Watching: -1, Helping: 99999}
	r = safeGameReport(v)
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), "PRIVATE-TOKEN") || r.Observation.Helping != 8192 || r.Observation.Watching != 0 {
		t.Fatal(string(b))
	}
}

func TestGameReportPreservesTransportWithoutFreeText(t *testing.T) {
	v := GameFilterView{Transport: GameTransportState{Stage: "tls_unanswered", NoTLSReply: 2}, Stats: GameFilterStats{Tunnel: true, TunnelReceived: 1234}}
	r := safeGameReport(v)
	if r.Transport.Stage != "tls_unanswered" || r.Transport.NoTLSReply != 2 || !r.Stats.Tunnel || r.Stats.TunnelReceived != 1234 {
		t.Fatal(r)
	}
	v.Transport = GameTransportState{Stage: "PRIVATE-TOKEN", Connecting: -1, NoTCPReply: 99999}
	r = safeGameReport(v)
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), "PRIVATE-TOKEN") || r.Transport.Connecting != 0 || r.Transport.NoTCPReply != 8192 {
		t.Fatal("unsafe transport report")
	}
}

func TestReportContext(t *testing.T) {
	if v := safeVersion("v0.1.3"); v != "0.1.3" {
		t.Errorf("версия: %q", v)
	}
	if v := safeVersion("PRIVATE"); v != "dev" {
		t.Errorf("мусор в версии: %q", v)
	}
	e := safeEngineReport(EngineState{Options: StartOptions{Voice: "badsum", Quic: "PRIVATE"}, Restarts: 2, Hello: &HelloStats{Complete: 5, Skipped: 1, Reasons: "PRIVATE"}})
	if e.Voice != "badsum" || e.Quic != "unknown" || e.Restarts != 2 || e.Complete != 5 || e.Skipped != 1 {
		t.Errorf("движок: %+v", e)
	}
	c := safeConflicts(conflictReport{Stopped: []string{"служба zapret", "winws.exe", "устаревшая запись драйвера WinDivert", "служба PRIVATE"}, Failed: []string{"GoodbyeDPI.exe"}})
	want := []string{"service:zapret", "winws.exe", "windivert-stale", "service:other"}
	if !slices.Equal(c.Stopped, want) || !slices.Equal(c.Failed, []string{"goodbyedpi.exe"}) {
		t.Errorf("конфликты: %+v", c)
	}
}

func TestTelegramCallDiagnosticsAreSeparateFromProxyAndPrivate(t *testing.T) {
	engine := &engineManager{phase: phaseRunning}
	engine.consumeLogLine(`{"time":"2026-11-27T02:07:20Z","level":"INFO","msg":"telegram_call_diagnostics","stun":5,"dtls":2,"legacy":-1,"directReplies":0,"relayActive":true,"relayAttempts":2,"relayFailures":1,"relayTx":7,"relayRx":2,"peer":"203.0.113.9:443","error":"PRIVATE"}`)
	state := engine.snapshot()
	report := buildSafeReport(state.Phase, TelegramState{}, nil, nil)
	report.TelegramCalls = state.telegramCalls
	stats := report.TelegramCalls
	if stats == nil || stats.STUN != 5 || stats.DTLS != 2 || stats.Legacy != 0 || stats.DirectReplies != 0 ||
		stats.RelayAttempts != 2 || stats.RelayFailures != 1 || !stats.RelayActive || stats.RelayTX != 7 || stats.RelayRX != 2 ||
		stats.LastChange != "2026-11-27T02:07:20Z" || report.Telegram.Running {
		t.Fatalf("unexpected Telegram call report: %+v", stats)
	}
	b, err := json.Marshal(report)
	if err != nil || strings.Contains(string(b), "203.0.113.9") || strings.Contains(string(b), "PRIVATE") || len(state.Logs) != 0 {
		t.Fatalf("private telemetry leaked into report or journal: %s, %v", b, err)
	}
	engine.phase = phaseStopped
	if engine.snapshot().telegramCalls != nil {
		t.Fatal("stopped engine reported stale call statistics")
	}
}

func TestLogReportTextKeepsEveryLineWithAddresses(t *testing.T) {
	lines := []LogLine{
		{At: "2026-12-08T03:18:32+03:00", Level: "INFO", Msg: "поток звука Discord: сводка", Attrs: "адрес=104.29.149.23:19320 пакетов_сервера=1"},
		{At: "not a time", Level: "WARN", Msg: "строка без времени"},
	}
	got := logReportText("0.1.90", time.Date(2026, 12, 8, 3, 20, 0, 0, time.Local), lines)
	for _, want := range []string{"Evasion 0.1.90", "Событий: 2", "INFO поток звука Discord: сводка адрес=104.29.149.23:19320 пакетов_сервера=1\r\n", "not a time WARN строка без времени\r\n"} {
		if !strings.Contains(got, want) {
			t.Fatalf("report misses %q:\n%s", want, got)
		}
	}
}

func TestLogHistoryOutlivesWindowRing(t *testing.T) {
	m := &engineManager{}
	for i := 0; i < logHistorySize*2; i++ {
		m.note("событие")
	}
	if got := len(m.logHistory()); got < logHistorySize || got > logHistorySize+logHistorySize/4 {
		t.Fatalf("history holds %d lines", got)
	}
	if len(m.logs) != logRingSize {
		t.Fatalf("window ring holds %d lines", len(m.logs))
	}
}
