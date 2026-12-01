package main

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fitting-1c/evasion-ui/internal/netcheck"
)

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
	got := tr.observe(healthSample{At: t0.Add(8 * time.Minute), Network: true, Failing: fail}, healthPersist)
	if !reflect.DeepEqual(got, []string{"discord-api"}) {
		t.Fatalf("8 минут подряд — поломка: %v", got)
	}
	if s := healthSummary(got, healthPersist); s != "Не работает дольше 8 мин: Discord · API" {
		t.Fatalf("заголовок: %q", s)
	}
	if d := tr.healthDetails(got, t0.Add(8*time.Minute)); len(d) != 2 || !strings.Contains(d[1], "TLS: таймаут") || !strings.Contains(d[1], "12:00:00") {
		t.Fatalf("подробности: %v", d)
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
}
