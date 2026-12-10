package main

import (
	"strings"
	"testing"
	"time"
)

func TestProblemVerdicts(t *testing.T) {
	services := []ServiceDiagnostic{
		{ID: "discord-api", Status: "ok"}, {ID: "discord-gateway", Status: "fail", Summary: "Нет ответа"},
		{ID: "instagram-web", Status: "ok"}, {ID: "telegram", Status: "ok"}, {ID: "telegram-web", Status: "ok"},
	}
	yt := YouTubeHealthView{Fresh: true, Phase: "healthy", MediaObserved: true, Checks: []YouTubeCheck{{Target: "site", OK: true}, {Target: "image", OK: false}}}
	logs := []LogLine{{Msg: "голос Discord: туннель готов, звук идёт через WARP"}, {Msg: "голос Discord: запасной туннель не поднялся, повтор позже"}}
	got := map[string]ProblemVerdict{}
	for _, v := range buildProblemVerdicts(true, []string{"instagram"}, services, yt, logs) {
		got[v.ID] = v
	}
	want := map[string]string{"discord": "fail", "discord-voice": "ok", "youtube": "fail", "instagram": "off", "threads": "off", "telegram": "ok"}
	for id, status := range want {
		if got[id].Status != status {
			t.Errorf("%s: %q, ожидалось %q (%s)", id, got[id].Status, status, got[id].Text)
		}
	}
	if !strings.Contains(got["youtube"].Text, "превью") {
		t.Errorf("YouTube должен назвать сбойную часть: %s", got["youtube"].Text)
	}
}

func TestVoiceVerdict(t *testing.T) {
	cases := []struct {
		msg, attrs, status string
		warpOff            bool
	}{
		{"голос Discord: туннель WARP не поднят, звук пока идёт напрямую", "", "fail", false},
		{"голос Discord: сервер молчит и после переподключения, запасного туннеля нет", "", "fail", false},
		{"голос Discord: включён сторонний VPN, туннель WARP опущен, звук идёт через VPN", "", "ok", false},
		{"голос Discord: звук переведён на новый туннель", "", "ok", false},
		{"голос Discord: канал WARP включён, жду запуск клиента", "", "unknown", false},
		{"поток звука Discord: звук от сервера идёт, способ закреплён", "", "ok", true},
		{"поток звука Discord: клиент шлёт звук, а сервер молчит", "пакетов_клиента=25 пакетов_сервера=0", "fail", true},
		{"поток звука Discord: сводка", "пакетов_клиента=30 пакетов_сервера=12", "ok", true},
		{"поток звука Discord: сводка", "пакетов_клиента=24 пакетов_сервера=0", "fail", true},
	}
	for _, c := range cases {
		if s, _ := voiceVerdict(true, c.warpOff, []LogLine{{Msg: "другое"}, {Msg: c.msg, Attrs: c.attrs}}); s != c.status {
			t.Errorf("%q (warpOff=%v): %q, ожидалось %q", c.msg, c.warpOff, s, c.status)
		}
	}
	if s, _ := voiceVerdict(false, false, nil); s != "unknown" {
		t.Error("без обхода голос не оценивается")
	}

	// Silence followed by unchanged cumulative summary stays fail.
	silenceThenStaleSummary := []LogLine{
		{Msg: "поток звука Discord: наблюдение запущено", Attrs: "адрес=1.2.3.4:50001"},
		{Msg: "поток звука Discord: звук от сервера идёт, способ закреплён", Attrs: "адрес=1.2.3.4:50001"},
		{Msg: "поток звука Discord: клиент шлёт звук, а сервер молчит", Attrs: "адрес=1.2.3.4:50001 пакетов_клиента=150 пакетов_сервера=50"},
		{Msg: "поток звука Discord: сводка", Attrs: "адрес=1.2.3.4:50001 пакетов_клиента=200 пакетов_сервера=50"},
	}
	if s, _ := voiceVerdict(true, true, silenceThenStaleSummary); s != "fail" {
		t.Fatalf("silence with unchanged summary = %q, want fail", s)
	}

	// Silence followed by summary with growing inbound packets -> recovered ok.
	silenceThenRecovered := []LogLine{
		{Msg: "поток звука Discord: наблюдение запущено", Attrs: "адрес=1.2.3.4:50001"},
		{Msg: "поток звука Discord: клиент шлёт звук, а сервер молчит", Attrs: "адрес=1.2.3.4:50001 пакетов_клиента=150 пакетов_сервера=50"},
		{Msg: "поток звука Discord: сводка", Attrs: "адрес=1.2.3.4:50001 пакетов_клиента=220 пакетов_сервера=95"},
	}
	if s, _ := voiceVerdict(true, true, silenceThenRecovered); s != "ok" {
		t.Fatalf("silence then growing inbound summary = %q, want ok", s)
	}

	// Switching servers: delayed stop of old server A must not hide active server B.
	serverSwitch := []LogLine{
		{Msg: "поток звука Discord: наблюдение запущено", Attrs: "адрес=1.2.3.4:50001"},
		{Msg: "поток звука Discord: звук от сервера идёт, способ закреплён", Attrs: "адрес=1.2.3.4:50001"},
		{Msg: "поток звука Discord: наблюдение запущено", Attrs: "адрес=5.6.7.8:50002"},
		{Msg: "поток звука Discord: звук от сервера идёт, способ закреплён", Attrs: "адрес=5.6.7.8:50002"},
		{Msg: "поток звука Discord: наблюдение снято", Attrs: "адрес=1.2.3.4:50001 пакетов_клиента=100 пакетов_сервера=90"},
	}
	if s, _ := voiceVerdict(true, true, serverSwitch); s != "ok" {
		t.Fatalf("delayed stop of old server hid active server = %q, want ok", s)
	}

	// Single ended flow with WARP off -> unknown.
	endedSingle := []LogLine{
		{Msg: "поток звука Discord: звук от сервера идёт, способ закреплён", Attrs: "адрес=1.2.3.4:50001"},
		{Msg: "поток звука Discord: наблюдение снято", Attrs: "адрес=1.2.3.4:50001 пакетов_клиента=100 пакетов_сервера=90"},
	}
	if s, _ := voiceVerdict(true, true, endedSingle); s != "unknown" {
		t.Fatalf("ended single flow = %q, want unknown", s)
	}
}

func TestProblemReportHasVerdictsAndJournal(t *testing.T) {
	text := problemReportText("0.1.90", "x", time.Unix(0, 0), []ProblemVerdict{{Name: "YouTube", Status: "fail", Text: "Не отвечает: превью"}}, []DiagnosticItem{{Name: "Права администратора", Status: "Есть"}}, nil, []LogLine{{Msg: "строка журнала"}})
	for _, s := range []string{"YouTube", "СБОЙ", "Права администратора", "строка журнала"} {
		if !strings.Contains(text, s) {
			t.Errorf("в отчёте нет %q", s)
		}
	}
}

func TestYouTubeVerdictTrustsLiveTraffic(t *testing.T) {
	health := YouTubeHealthView{Running: true, Fresh: true, Phase: "unavailable", MediaObserved: true, Checks: []YouTubeCheck{{Target: "media_transport", OK: false}}}
	find := func(logs []LogLine) ProblemVerdict {
		for _, v := range buildProblemVerdicts(true, nil, nil, health, logs) {
			if v.ID == "youtube" {
				return v
			}
		}
		t.Fatal("нет вердикта YouTube")
		return ProblemVerdict{}
	}
	live := []LogLine{{Msg: "диагностика соединений", Attrs: "сводка=Discord: подключений 100, удачно 85; YouTube: подключений 185, удачно 148, без ответа 10; YouTube видео: подключений 87, удачно 44, без ответа 19"}}
	if v := find(live); v.Status != "ok" {
		t.Fatalf("видео идёт, а вердикт %+v", v)
	}
	dead := []LogLine{{Msg: "диагностика соединений", Attrs: "сводка=YouTube видео: подключений 40, удачно 2, без ответа 38"}}
	if v := find(dead); v.Status != "fail" {
		t.Fatalf("видео не идёт, а вердикт %+v", v)
	}
	if v := find(nil); v.Status != "fail" {
		t.Fatalf("без сводки вердикт %+v", v)
	}
}

func TestTelegramVerdictAppOverWeb(t *testing.T) {
	services := []ServiceDiagnostic{{ID: "telegram", Status: "ok"}, {ID: "telegram-web", Status: "fail", Summary: "Сервис не ответил на этапе «TCP»"}}
	for _, v := range buildProblemVerdicts(true, nil, services, YouTubeHealthView{}, nil) {
		if v.ID == "telegram" && v.Status != "ok" {
			t.Fatalf("приложение работает, а вердикт %+v", v)
		}
	}
}

func TestTelegramCallsVerdict(t *testing.T) {
	cases := []struct {
		name    string
		running bool
		calls   *reportTelegramCalls
		want    string
	}{
		{"stopped", false, &reportTelegramCalls{STUN: 10}, "unknown"},
		{"no-calls", true, nil, "unknown"},
		{"empty-stats", true, &reportTelegramCalls{}, "unknown"},
		{"direct-two-way", true, &reportTelegramCalls{STUN: 4, DirectReplies: 2}, "ok"},
		{"warp-two-way", true, &reportTelegramCalls{STUN: 6, RelayActive: true, RelayTX: 10, RelayRX: 8}, "ok"},
		{"warp-opening", true, &reportTelegramCalls{STUN: 5, RelayOpening: true}, "unknown"},
		{"direct-one-way-fail", true, &reportTelegramCalls{STUN: 6, DirectReplies: 0}, "fail"},
		{"warp-one-way-fail", true, &reportTelegramCalls{STUN: 6, RelayActive: true, RelayTX: 12, RelayRX: 0}, "fail"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := telegramCallsVerdict(tc.running, tc.calls)
			if got != tc.want {
				t.Fatalf("telegramCallsVerdict = %q, want %q", got, tc.want)
			}
		})
	}
	now := time.Now()
	stale := &reportTelegramCalls{
		LastChange:    now.Add(-5 * time.Minute).UTC().Format(time.RFC3339Nano),
		STUN:          10,
		DirectReplies: 5,
	}
	if got, _ := telegramCallsVerdictAt(true, stale, now); got != "unknown" {
		t.Fatalf("stale call verdict = %q, want unknown", got)
	}
	// Delta: prior call succeeded, second call has outbound with no new replies -> fail.
	prevOK := &reportTelegramCalls{STUN: 10, DirectReplies: 5}
	nextFail := &reportTelegramCalls{STUN: 16, DirectReplies: 5}
	if got, _ := telegramCallsDeltaVerdict(prevOK, nextFail, now); got != "fail" {
		t.Fatalf("delta after prior ok call = %q, want fail", got)
	}
	// Delta: ended unanswered call with no new packets -> unknown (no repeated false outage).
	if got, _ := telegramCallsDeltaVerdict(nextFail, nextFail, now); got != "unknown" {
		t.Fatalf("delta with unchanged counters = %q, want unknown", got)
	}
}

func TestTelegramProtocolDiagnosticsSeparation(t *testing.T) {
	now := time.Now()
	stamp := now.Format(time.RFC3339Nano)
	routes := []TelegramRoute{
		{DC: 2, Media: false, IPv6: false, Status: "verified", LatencyMS: 45, CheckedAt: stamp},
		{DC: 4, Media: false, IPv6: true, Status: "verified", LatencyMS: 60, CheckedAt: stamp},
		{DC: 2, Media: true, IPv6: false, Status: "failed", CheckedAt: stamp},
	}
	msgDiag, mediaDiag := telegramProtocolDiagnostics(routes, now.Add(-time.Second))
	if msgDiag.ID != "telegram" || msgDiag.Status != "ok" {
		t.Fatalf("messages diagnostic = %+v, want ok", msgDiag)
	}
	if !strings.Contains(msgDiag.Summary, "DC2") || !strings.Contains(msgDiag.Summary, "DC4") {
		t.Fatalf("messages summary missing per-DC info: %q", msgDiag.Summary)
	}
	if !strings.Contains(msgDiag.Steps[0].Detail, "IPv6: DC4") {
		t.Fatalf("messages detail missing IPv6 info: %q", msgDiag.Steps[0].Detail)
	}
	if mediaDiag.ID != "telegram-media" || mediaDiag.Status != "fail" {
		t.Fatalf("media diagnostic = %+v, want fail when only messages passed", mediaDiag)
	}
}

func TestDiscordCDNVerdictPrefersClientProxyAndHandlesUnknown(t *testing.T) {
	find := func(verdicts []ProblemVerdict, id string) ProblemVerdict {
		for _, v := range verdicts {
			if v.ID == id {
				return v
			}
		}
		t.Fatalf("verdict %q not found", id)
		return ProblemVerdict{}
	}
	// Direct CDN blocked, Discord client proxy passes -> ok.
	v1 := find(buildProblemVerdicts(true, nil, []ServiceDiagnostic{
		{ID: "discord-cdn", Status: "fail", Summary: "timeout"},
		{ID: discordCDNClientDiagnostic, Status: "ok", Summary: "ok"},
	}, YouTubeHealthView{}, nil), "discord-cdn")
	if v1.Status != "ok" {
		t.Fatalf("direct fail + client ok = %+v, want ok", v1)
	}
	// Direct CDN passes, Discord not running (client route unknown) -> ok.
	v2 := find(buildProblemVerdicts(true, nil, []ServiceDiagnostic{
		{ID: "discord-cdn", Status: "ok", Summary: "ok"},
		{ID: discordCDNClientDiagnostic, Status: "unknown", Summary: "Discord не запущен"},
	}, YouTubeHealthView{}, nil), "discord-cdn")
	if v2.Status != "ok" {
		t.Fatalf("direct ok + client unknown = %+v, want ok", v2)
	}
	// Client proxy fails -> fail.
	v3 := find(buildProblemVerdicts(true, nil, []ServiceDiagnostic{
		{ID: "discord-cdn", Status: "ok", Summary: "ok"},
		{ID: discordCDNClientDiagnostic, Status: "fail", Summary: "proxy fail"},
	}, YouTubeHealthView{}, nil), "discord-cdn")
	if v3.Status != "fail" {
		t.Fatalf("client fail = %+v, want fail", v3)
	}
}
