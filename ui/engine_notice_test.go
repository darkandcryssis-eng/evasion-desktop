package main

import "testing"

func TestPassingEngineStatesAreNoticesNotErrors(t *testing.T) {
	m := newEngineManager()
	m.consumeLogLine(`{"time":"t","level":"ERROR","msg":"ТРЕВОГА: связность потеряна, killswitch включил прозрачный режим"}`)
	st := m.snapshot()
	if st.Error != "" || st.Notice != "Интернет пропал. Обход ждёт сеть и продолжит сам" {
		t.Fatalf("offline: error=%q notice=%q", st.Error, st.Notice)
	}
	m.consumeLogLine(`{"time":"t","level":"WARN","msg":"связность восстановлена, перехват возобновлён"}`)
	if st = m.snapshot(); st.Notice != "" {
		t.Fatalf("restored: notice=%q", st.Notice)
	}
	m.consumeLogLine(`{"time":"t","level":"ERROR","msg":"полный обвал портфеля: ни одной действующей стратегии","целей":3}`)
	if st = m.snapshot(); st.Error != "" || st.Notice == "" {
		t.Fatalf("blackout: error=%q notice=%q", st.Error, st.Notice)
	}
	m.consumeLogLine(`{"time":"t","level":"INFO","msg":"обвал портфеля снят: действующая стратегия найдена"}`)
	if st = m.snapshot(); st.Notice != "" {
		t.Fatalf("blackout over: notice=%q", st.Notice)
	}
	m.consumeLogLine(`{"time":"t","level":"ERROR","msg":"WinDivert не открылся"}`)
	if st = m.snapshot(); st.Error != "WinDivert не открылся" {
		t.Fatalf("real error lost: %q", st.Error)
	}
}

func TestDiscordResultHidesTechnicalDetails(t *testing.T) {
	r := discordStartResult{Version: "app-1.0.9271", Tunnel: true}
	if got := discordResult(r, nil); got != "Discord запущен через обход" {
		t.Fatalf("window text %q", got)
	}
	if got := discordDetail(r, nil); got != "Discord запущен: app-1.0.9271 (DoH выключен; через локальный прокси)" {
		t.Fatalf("journal text %q", got)
	}
}
