package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fitting-1c/evasion-ui/internal/netcheck"
)

func TestHealthCheckBlockedHTTPStatuses(t *testing.T) {
	for _, tc := range []struct {
		code    string
		status  int
		blocked bool
	}{
		{"http_403", 0, true}, {"http_451", 0, true},
		{"https_error", 403, true}, {"https_error", 451, true},
		{"http_404", 404, false}, {"http_429", 429, false},
	} {
		r := netcheck.Result{Status: "fail", Steps: []netcheck.Step{{ID: "https", Code: tc.code, HTTPStatus: tc.status}}}
		if failed := healthCheckFailed(r) != ""; failed != tc.blocked {
			t.Errorf("HTTP %s / %d: failure=%v", tc.code, tc.status, failed)
		}
	}
}

func TestHealthTrackerNeedsPersistentFailure(t *testing.T) {
	var tr healthTracker
	t0 := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	fail := map[string]string{"discord-api": "TLS: таймаут"}
	if got := tr.observe(healthSample{At: t0, Network: true, Failing: fail}, healthPersist); got != nil {
		t.Fatalf("первая неудача — ещё не поломка: %v", got)
	}
	if got := tr.observe(healthSample{At: t0.Add(4 * time.Minute), Network: true, Failing: fail}, healthPersist); got != nil {
		t.Fatalf("4 минуты — рано: %v", got)
	}
	fail["discord-api"] = "HTTPS: таймаут"
	got := tr.observe(healthSample{At: t0.Add(8 * time.Minute), Network: true, Failing: fail}, healthPersist)
	if !reflect.DeepEqual(got, []string{"discord-api"}) {
		t.Fatalf("8 минут подряд — поломка: %v", got)
	}
	if s := healthSummary(got, healthPersist, nil); s != "Состояние у пользователя неизвестно; фоновая проверка не проходит 8 мин: Discord · API" {
		t.Fatalf("заголовок: %q", s)
	}
	if d := tr.healthDetails(got); len(d) != 4 || !strings.Contains(d[1], "фоновая проверка не прошла: TLS: таймаут") || !strings.Contains(d[1], "12:00:00") || !strings.Contains(d[2], "12:04:00") || !strings.Contains(d[3], "HTTPS: таймаут") {
		t.Fatalf("подробности: %v", d)
	}
}

func TestHealthSummaryDistinguishesClientEvidence(t *testing.T) {
	for _, tc := range []struct {
		broken    []string
		confirmed map[string]bool
		want      string
	}{
		{[]string{"instagram-web"}, nil, "Состояние у пользователя неизвестно; фоновая проверка не проходит 8 мин: Instagram"},
		{[]string{"threads-web"}, nil, "Состояние у пользователя неизвестно; фоновая проверка не проходит 8 мин: Threads"},
		{[]string{"instagram-web", "threads-web"}, nil, "Состояние у пользователя неизвестно; фоновая проверка не проходит 8 мин: Instagram, Threads"},
		{[]string{"discord-voice"}, map[string]bool{"discord-voice": true}, "Сбой дольше 8 мин: Discord · голос"},
		{[]string{"discord-voice", "instagram-web"}, map[string]bool{"discord-voice": true}, "Сбой дольше 8 мин: Discord · голос, Instagram · фоновая проверка"},
	} {
		if got := healthSummary(tc.broken, healthPersist, tc.confirmed); got != tc.want {
			t.Errorf("summary = %q, want %q", got, tc.want)
		}
	}
	probe := netcheck.Result{
		ID: netcheck.InstagramWeb.ID, Status: "fail", Route: netcheck.RouteEvasionProxy,
		Steps: []netcheck.Step{{ID: "proxy", Code: "proxy_refused", HTTPStatus: 502}},
	}
	if got := healthCheckFailed(probe); !strings.Contains(got, "proxy_refused") {
		t.Fatalf("CONNECT refusal did not count as a failed health probe: %q", got)
	}
}

func TestHealthTrackerRecoveryAndNetworkLossReset(t *testing.T) {
	var tr healthTracker
	t0 := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	fail := map[string]string{"youtube": "unavailable"}
	tr.observe(healthSample{At: t0, Network: true, Failing: fail}, healthPersist)
	// Сервис ожил — счёт начинается заново.
	tr.observe(healthSample{At: t0.Add(4 * time.Minute), Network: true}, healthPersist)
	if got := tr.observe(healthSample{At: t0.Add(8 * time.Minute), Network: true, Failing: fail}, healthPersist); got != nil {
		t.Fatalf("после восстановления счёт заново: %v", got)
	}
	// Пропал весь интернет — это не сбой обхода.
	if got := tr.observe(healthSample{At: t0.Add(12 * time.Minute), Network: false, Failing: fail}, healthPersist); got != nil {
		t.Fatalf("без интернета отчёта нет: %v", got)
	}
	if got := tr.observe(healthSample{At: t0.Add(16 * time.Minute), Network: true, Failing: fail}, healthPersist); got != nil {
		t.Fatalf("после возврата сети счёт заново: %v", got)
	}
}

func TestTelegramStuck(t *testing.T) {
	prev := telegramCounters{Connections: 10, BytesDown: 5000, Failures: 2}
	if !telegramStuck(prev, telegramCounters{Connections: 14, BytesDown: 5000, Failures: 6}) {
		t.Fatal("подключается без данных — застрял")
	}
	if telegramStuck(prev, telegramCounters{Connections: 14, BytesDown: 9000, Failures: 6}) {
		t.Fatal("данные идут — не застрял")
	}
	if telegramStuck(prev, prev) {
		t.Fatal("клиент не подключался — не застрял")
	}
}

func TestInstagramHealthRequiresKnownRoute(t *testing.T) {
	failed := netcheck.Result{
		ID: netcheck.InstagramWeb.ID, Status: "fail", Route: netcheck.RouteUnknown,
		Steps: []netcheck.Step{{ID: "route", Code: "route_timeout"}},
	}
	if got := healthCheckFailed(failed); got != "" {
		t.Fatalf("route selection failure counted as a bypass failure: %s", got)
	}
	failed.Route, failed.Steps[0] = netcheck.RouteEvasionProxy, netcheck.Step{ID: "tls", Code: "tls_timeout"}
	if got := healthCheckFailed(failed); !strings.Contains(got, "tls_timeout") || !strings.Contains(got, netcheck.RouteEvasionProxy) {
		t.Fatalf("routed failure lost stage or route: %s", got)
	}
	failed.Route, failed.ConfiguredRoute = netcheck.RouteDirect, netcheck.RouteSystemProxy
	if got := healthCheckFailed(failed); !strings.Contains(got, "прямая проверка; в системе задан чужой прокси") || strings.Contains(got, netcheck.RouteSystemProxy) {
		t.Fatalf("direct probe mislabeled under foreign proxy: %s", got)
	}
}

func TestLiveTrafficQuietsProbeFailure(t *testing.T) {
	prev := map[string]liveCount{"Threads": {Connections: 10, OK: 8, Failed: 2}, "Discord": {Connections: 100, OK: 90, Failed: 10}}
	cur := map[string]liveCount{"Threads": {Connections: 28, OK: 26, Failed: 2}, "Discord": {Connections: 110, OK: 92, Failed: 18}}
	failing := map[string]string{"threads-web": "TLS: tls_error", "discord-api": "TLS: tls_timeout", "youtube": "unavailable"}
	if got := quietLiveServices(failing, prev, cur); !reflect.DeepEqual(got, []string{"threads-web"}) {
		t.Fatalf("quiet = %v", got)
	}
	if _, ok := failing["threads-web"]; ok {
		t.Fatal("Threads с удачным живым трафиком остался сбоем")
	}
	if _, ok := failing["discord-api"]; !ok {
		t.Fatal("Discord: сорвавшихся больше удачных — это сбой")
	}
	if _, ok := failing["youtube"]; !ok {
		t.Fatal("YouTube не сверяется с диагностикой соединений")
	}
	gateway := map[string]string{"discord-gateway": "GATEWAY: no_hello"}
	busy := map[string]liveCount{"Discord": {Connections: 200, OK: 190, Failed: 10}}
	if got := quietLiveServices(gateway, prev, busy); got != nil {
		t.Fatalf("удачный трафик API и CDN не скрывает сбой шлюза: %v", got)
	}
	if got := quietLiveServices(map[string]string{"threads-web": "x"}, nil, cur); got != nil {
		t.Fatalf("первая проверка без прошлых счётчиков: %v", got)
	}
}

func TestLiveTrafficWorks(t *testing.T) {
	for _, tc := range []struct {
		prev, cur liveCount
		want      bool
	}{
		{liveCount{10, 8, 2}, liveCount{10, 8, 2}, false},  // трафика не было
		{liveCount{10, 8, 2}, liveCount{12, 8, 4}, false},  // только срывы
		{liveCount{10, 8, 2}, liveCount{14, 10, 4}, false}, // поровну
		{liveCount{10, 8, 2}, liveCount{13, 10, 3}, true},
		{liveCount{50, 45, 5}, liveCount{3, 3, 0}, true},  // движок перезапущен
		{liveCount{50, 45, 5}, liveCount{3, 0, 3}, false}, // перезапущен, всё срывается
	} {
		if got := liveTrafficWorks(tc.prev, tc.cur, 0); got != tc.want {
			t.Errorf("liveTrafficWorks(%+v, %+v) = %v, want %v", tc.prev, tc.cur, got, tc.want)
		}
	}
}

func TestLiveTrafficIgnoresWatcherProbes(t *testing.T) {
	prev := liveCount{Connections: 10, OK: 8, Failed: 2}
	// Единственное «удачное» соединение — проваленная проверка самого сторожа.
	if liveTrafficWorks(prev, liveCount{Connections: 11, OK: 9, Failed: 2}, 1) {
		t.Fatal("соединение проверки засчитано живым трафиком")
	}
	if !liveTrafficWorks(prev, liveCount{Connections: 13, OK: 11, Failed: 2}, 1) {
		t.Fatal("живой трафик сверх проверки не засчитан")
	}
	failing := map[string]string{"discord-api": "HTTPS: таймаут"}
	only := map[string]liveCount{"Discord": {Connections: 12, OK: 10, Failed: 2}}
	if got := quietLiveServices(failing, map[string]liveCount{"Discord": prev}, only); got != nil {
		t.Fatalf("две проверки Discord — не живой трафик: %v", got)
	}
}

func TestLiveCountsReadsEngineDiagnostics(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "state"), 0o755); err != nil {
		t.Fatal(err)
	}
	data := `{"stats":{"Threads":{"connections":18,"ok":15,"noReply":1,"reset":1,"resetForged":1,"stalled":1}}}`
	if err := os.WriteFile(filepath.Join(dir, "state", "conndiag.json"), []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := liveCounts(dir)["Threads"]; got != (liveCount{Connections: 18, OK: 15, Failed: 3}) {
		t.Fatalf("liveCounts = %+v", got)
	}
	if liveCounts(t.TempDir()) != nil {
		t.Fatal("без файла диагностики счётчиков нет")
	}
}
