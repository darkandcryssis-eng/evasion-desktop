package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	wr "github.com/wailsapp/wails/v2/pkg/runtime"
)

// ProblemVerdict — итог проверки одного сервиса простыми словами.
type ProblemVerdict struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"` // ok | fail | unknown | off
	Text   string `json:"text"`
}

// RunProblemCheck — кнопка «Не работает»: проверяет сервисы и возвращает по
// одному итогу на каждый.
func (a *App) RunProblemCheck() ([]ProblemVerdict, error) {
	if !a.serviceMu.TryLock() {
		return nil, errors.New("проверка уже выполняется")
	}
	defer a.serviceMu.Unlock()
	a.runServiceDiagnostics()
	return a.problemVerdicts(), nil
}

func (a *App) problemVerdicts() []ProblemVerdict {
	engine := a.engine.snapshot()
	return buildProblemVerdicts(engine.Phase == phaseRunning, engine.Options.servicesOff(), a.reportServiceDiagnostics(), a.youTubeHealth(), a.engine.logHistory(), engine.telegramCalls)
}

func buildProblemVerdicts(running bool, off []string, services []ServiceDiagnostic, youtube YouTubeHealthView, logs []LogLine, calls ...*reportTelegramCalls) []ProblemVerdict {
	disabled := map[string]bool{}
	for _, id := range off {
		disabled[id] = true
	}
	byID := map[string]ServiceDiagnostic{}
	for _, s := range services {
		byID[s.ID] = s
	}
	// probe сводит несколько проверок связи в один итог: сбой любой — сбой.
	probe := func(ids ...string) (string, string) {
		status, text := "unknown", "Не проверено"
		for _, id := range ids {
			s, ok := byID[id]
			if !ok || s.Status == "" {
				continue
			}
			if s.Status != "ok" {
				text := s.Summary
				if s.Advice != "" {
					text += ". " + s.Advice
				}
				return "fail", text
			}
			status, text = "ok", "Отвечает"
		}
		return status, text
	}
	add := func(out []ProblemVerdict, id, name, service string, status, text string) []ProblemVerdict {
		if service != "" && disabled[service] {
			status, text = "off", "Выключен в «Сервисах», Evasion его не трогает"
		}
		return append(out, ProblemVerdict{ID: id, Name: name, Status: status, Text: text})
	}
	var out []ProblemVerdict
	if youtube.Phase == "mobile_allowlist" {
		out = add(out, "network", "Доступ к сети", "", "unknown", "Похоже на мобильный режим белых списков: российские сайты отвечают, внешние недоступны. Автоподбор приостановлен.")
	}
	s, t := probe("discord-api", "discord-gateway", discordClientDiagnostic, discordGatewayClientDiagnostic)
	out = add(out, "discord", "Discord", "discord", s, t)
	// Для CDN приоритетен путь клиента (через прокси Discord): если он отвечает,
	// сбой прямого маршрута не значит, что CDN не работает. Если клиент не
	// запущен (unknown), опираемся на прямую проверку.
	if client, ok := byID[discordCDNClientDiagnostic]; ok && (client.Status == "ok" || client.Status == "fail") {
		s, t = probe(discordCDNClientDiagnostic)
	} else {
		s, t = probe("discord-cdn")
	}
	out = add(out, "discord-cdn", "Discord CDN", "discord", s, t)
	s, t = voiceVerdict(running, disabled["voice-warp"], logs)
	out = add(out, "discord-voice", "Голос Discord", "discord", s, t)
	s, t = youtubeVerdict(running, youtube)
	// Автопроверка открывает свои соединения, и они срываются чаще, чем у
	// браузера, который повторяет попытки сам. Если по журналу видео у
	// браузера реально идёт, сбой автопроверки не значит, что YouTube лежит.
	if s == "fail" || (s == "unknown" && running) {
		if total, good := connSummary(logs, "YouTube видео"); good > 0 && good*3 >= total {
			s, t = "ok", fmt.Sprintf("Видео идёт (%d из %d соединений удачны). Часть соединений срывается, браузер повторяет их сам", good, total)
		}
	}
	out = add(out, "youtube", "YouTube", "youtube", s, t)
	s, t = probe("instagram-web")
	out = add(out, "instagram", "Instagram", "instagram", s, t)
	s, t = probe("threads-web")
	out = add(out, "threads", "Threads", "instagram", s, t)
	s, t = probe("telegram")
	// Сайт web.telegram.org Evasion не обходит: его сбой не должен перекрывать
	// работающее приложение.
	if ws, _ := probe("telegram-web"); s == "ok" && ws == "fail" {
		t = "Приложение отвечает. Сайт web.telegram.org не открывается, Evasion его не обходит"
	} else if s == "unknown" {
		s, t = ws, "Сайт: "+t
		if ws == "ok" {
			t = "Сайт отвечает"
		} else if ws == "fail" {
			_, t = probe("telegram-web")
		}
	}
	out = add(out, "telegram", "Telegram", "", s, t)
	s, t = probe("telegram-media")
	out = add(out, "telegram-media", "Telegram медиа", "", s, t)
	var tgCalls *reportTelegramCalls
	if len(calls) > 0 {
		tgCalls = calls[0]
	}
	s, t = telegramCallsVerdict(running, tgCalls)
	out = add(out, "telegram-calls", "Звонки Telegram", "", s, t)
	return out
}

const telegramCallsFreshWindow = 2 * time.Minute

// telegramCallsVerdict оценивает двусторонний UDP голосовых и видеозвонков
// Telegram отдельно от MTProto/WSS (сообщений и медиа).
func telegramCallsVerdict(running bool, calls *reportTelegramCalls) (string, string) {
	return telegramCallsVerdictAt(running, calls, time.Now())
}

func telegramCallsVerdictAt(running bool, calls *reportTelegramCalls, now time.Time) (string, string) {
	if !running {
		return "unknown", "Обход выключен"
	}
	if calls == nil {
		return "unknown", "Активных звонков Telegram не было"
	}
	if calls.LastChange != "" && !calls.RelayActive && !calls.RelayOpening {
		if t, err := time.Parse(time.RFC3339Nano, calls.LastChange); err == nil && now.Sub(t) > telegramCallsFreshWindow {
			return "unknown", "Активных звонков Telegram не было"
		}
	}
	outbound := calls.STUN + calls.DTLS + calls.Legacy + calls.RelayTX
	inbound := calls.DirectReplies + calls.RelayRX
	if outbound == 0 && inbound == 0 && !calls.RelayOpening && !calls.RelayActive {
		return "unknown", "Активных звонков Telegram не было"
	}
	if calls.RelayRX > 0 {
		return "ok", "Двусторонний UDP звонка идёт через резерв WARP"
	}
	if calls.DirectReplies > 0 {
		return "ok", "Двусторонний UDP звонка идёт напрямую"
	}
	if calls.RelayOpening {
		return "unknown", "Поднимается резервный канал WARP для звонка"
	}
	if calls.RelayTX >= 8 && calls.RelayRX == 0 {
		return "fail", "Звонок идёт через WARP, но входящего UDP нет"
	}
	if outbound >= 4 && inbound == 0 {
		return "fail", "Исходящие пакеты звонка есть, но двустороннего ответа UDP нет"
	}
	return "unknown", "Звонок инициируется, ожидается ответ UDP"
}

// telegramCallsDeltaVerdict оценивает прирост счётчиков звонков Telegram между
// соседними пробами healthWatch, чтобы прошлые звонки не маскировали новые сбои
// и завершённый звонок не повторял ложный сбой после сброса трубки.
func telegramCallsDeltaVerdict(prev, cur *reportTelegramCalls, now time.Time) (string, string) {
	if cur == nil {
		return "unknown", ""
	}
	if prev == nil {
		return telegramCallsVerdictAt(true, cur, now)
	}
	if cur.RelayOpening {
		return "unknown", ""
	}
	curOut := cur.STUN + cur.DTLS + cur.Legacy + cur.RelayTX
	prevOut := prev.STUN + prev.DTLS + prev.Legacy + prev.RelayTX
	curIn := cur.DirectReplies + cur.RelayRX
	prevIn := prev.DirectReplies + prev.RelayRX
	if curOut < prevOut || curIn < prevIn {
		// Счётчики перезапустились (новый запуск движка).
		return telegramCallsVerdictAt(true, cur, now)
	}
	deltaOut := curOut - prevOut
	deltaIn := curIn - prevIn
	deltaRelayTX := cur.RelayTX - prev.RelayTX
	deltaRelayRX := cur.RelayRX - prev.RelayRX
	if deltaOut == 0 && deltaIn == 0 {
		return "unknown", ""
	}
	if deltaIn > 0 {
		return "ok", ""
	}
	if deltaRelayTX >= 8 && deltaRelayRX == 0 {
		return "fail", "Звонок идёт через WARP, но входящего UDP нет"
	}
	if deltaOut >= 4 && deltaIn == 0 {
		return "fail", "Исходящие пакеты звонка есть, но двустороннего ответа UDP нет"
	}
	return "unknown", ""
}

// connSummary читает из последней сводки соединений в журнале счётчики
// сервиса: сколько соединений было и сколько из них получили ответ.
func connSummary(logs []LogLine, service string) (total, good int) {
	for i := len(logs) - 1; i >= 0; i-- {
		if logs[i].Msg != "диагностика соединений" {
			continue
		}
		_, rest, ok := strings.Cut(logs[i].Attrs, service+": подключений ")
		if !ok {
			return 0, 0
		}
		if _, err := fmt.Sscanf(rest, "%d, удачно %d", &total, &good); err != nil {
			return 0, 0
		}
		return total, good
	}
	return 0, 0
}

func youtubeVerdict(running bool, h YouTubeHealthView) (string, string) {
	if !running {
		return "unknown", "Обход выключен, YouTube не проверяется"
	}
	if !h.Fresh {
		return "unknown", "Автопроверка ещё не дала результата"
	}
	if h.Phase == "inconclusive" || h.Phase == "mobile_allowlist" {
		return "unknown", "Автопроверка не подтвердила работу обхода"
	}
	names := map[string]string{"site": "сайт", "image": "превью", "media_transport": "видео"}
	var failed []string
	for _, c := range h.Checks {
		if n, ok := names[c.Target]; ok && !c.OK && c.Outcome != "inconclusive" && (c.Target != "media_transport" || h.MediaObserved) {
			failed = append(failed, n)
		}
	}
	switch {
	case len(failed) > 0:
		return "fail", "Не отвечает: " + strings.Join(failed, ", ")
	case h.Phase == "healthy" || h.Phase == "recovered" || h.Phase == "awaiting_media":
		if !h.MediaObserved {
			return "ok", "Сайт и превью отвечают. Видео проверится, когда откроете ролик"
		}
		return "ok", "Сайт, превью и видео отвечают"
	case h.Phase == "checking" || h.Phase == "recovering":
		return "unknown", "Идёт подбор способа"
	}
	return "fail", "Автопроверка сообщает о сбое"
}

// voiceVerdict судит о двустороннем голосе Discord по последним записям
// журнала: либо по наблюдению двустороннего UDP-потока («поток звука Discord»),
// либо по состоянию туннеля WARP («голос Discord»).
func voiceVerdict(running, warpOff bool, logs []LogLine) (string, string) {
	if !running {
		return "unknown", "Обход выключен"
	}
	const (
		warpPrefix = "голос Discord: "
		flowPrefix = "поток звука Discord: "
	)
	closedAddrs := map[string]bool{}
	latestSummaryIn := map[string]int{}
	hasOpenSummaryOK := func() bool {
		for _, inPkts := range latestSummaryIn {
			if inPkts >= 3 {
				return true
			}
		}
		return false
	}
	for i := len(logs) - 1; i >= 0; i-- {
		if msg, ok := strings.CutPrefix(logs[i].Msg, flowPrefix); ok {
			addr := voiceFlowAddr(logs[i].Attrs)
			if closedAddrs[addr] {
				continue
			}
			switch {
			case strings.Contains(msg, "наблюдение снято"):
				// Звонок на этом сервере завершён: более ранние записи этого же
				// адреса не относятся к активному состоянию, но другой активный
				// сервер (при переключении канала) остаётся видимым.
				closedAddrs[addr] = true
				delete(latestSummaryIn, addr)
			case strings.Contains(msg, "наблюдение запущено"):
				if inPkts, ok := latestSummaryIn[addr]; ok && inPkts >= 3 {
					return "ok", "Двусторонний голосовой поток идёт"
				}
				closedAddrs[addr] = true
			case strings.Contains(msg, "сервер молчит"):
				_, silenceIn := voiceFlowPacketCounts(logs[i].Attrs)
				if inPkts, ok := latestSummaryIn[addr]; ok && inPkts > silenceIn {
					// После сбоя пришли новые входящие пакеты — поток восстановился.
					return "ok", "Двусторонний голосовой поток идёт"
				}
				return "fail", "Клиент шлёт голос, но сервер не отвечает (нет двустороннего UDP)"
			case strings.Contains(msg, "звук от сервера идёт"):
				return "ok", "Двусторонний голосовой поток подтверждён"
			case strings.Contains(msg, "сводка"):
				outPkts, inPkts := voiceFlowPacketCounts(logs[i].Attrs)
				if _, seen := latestSummaryIn[addr]; !seen {
					if outPkts >= 20 && inPkts == 0 {
						return "fail", "Клиент шлёт голос, но сервер не отвечает (нет двустороннего UDP)"
					}
					latestSummaryIn[addr] = inPkts
				}
			}
			continue
		}
		if warpOff {
			continue
		}
		msg, ok := strings.CutPrefix(logs[i].Msg, warpPrefix)
		if !ok {
			continue
		}
		if hasOpenSummaryOK() {
			return "ok", "Двусторонний голосовой поток идёт"
		}
		has := func(s string) bool { return strings.Contains(msg, s) }
		switch {
		case has("сервер молчит"):
			return "fail", "Туннель работает, но голосовой сервер не отвечает"
		case has("не зарегистрировано"), has("не поднят"), has("не поднялся, повтор") && !has("запасной"), has("перестал отвечать"), has("не запущен"):
			return "fail", "Туннель WARP не поднимается, звук идёт напрямую"
		case has("сторонний VPN"):
			return "ok", "Звук идёт через сторонний VPN"
		case has("жду запуск клиента"), has("клиент закрыт"):
			return "unknown", "Discord не запущен"
		}
		return "ok", "Звук идёт через туннель WARP"
	}
	if hasOpenSummaryOK() {
		return "ok", "Двусторонний голосовой поток идёт"
	}
	if warpOff {
		return "unknown", "WARP для голоса выключен, активного голосового потока нет"
	}
	return "unknown", "В журнале нет записей о голосе"
}

func voiceFlowAddr(attrs string) string {
	_, rest, ok := strings.Cut(attrs, "адрес=")
	if !ok {
		return ""
	}
	addr, _, _ := strings.Cut(rest, " ")
	return addr
}

func voiceFlowPacketCounts(attrs string) (outPkts, inPkts int) {
	if _, rest, ok := strings.Cut(attrs, "пакетов_клиента="); ok {
		_, _ = fmt.Sscanf(rest, "%d", &outPkts)
	}
	if _, rest, ok := strings.Cut(attrs, "пакетов_сервера="); ok {
		_, _ = fmt.Sscanf(rest, "%d", &inPkts)
	}
	return outPkts, inPkts
}

var problemStatusText = map[string]string{"ok": "РАБОТАЕТ", "fail": "СБОЙ", "unknown": "НЕ ПРОВЕРЕНО", "off": "ВЫКЛЮЧЕН"}

// problemReportText — один файл для разбора: итоги, состояние приложения,
// шаги проверок и журнал подключения.
func problemReportText(version, build string, now time.Time, verdicts []ProblemVerdict, items []DiagnosticItem, services []ServiceDiagnostic, logs []LogLine) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Evasion %s %s, отчёт «Не работает»\r\nСоставлен: %s\r\n\r\n== Сервисы ==\r\n", version, build, now.Format("2006-01-02 15:04:05"))
	for _, v := range verdicts {
		fmt.Fprintf(&b, "%-14s %-13s %s\r\n", v.Name, problemStatusText[v.Status], v.Text)
	}
	b.WriteString("\r\n== Состояние приложения ==\r\n")
	for _, it := range items {
		fmt.Fprintf(&b, "%s: %s. %s\r\n", it.Name, it.Status, it.Detail)
	}
	b.WriteString("\r\n== Шаги проверок ==\r\n")
	for _, s := range services {
		fmt.Fprintf(&b, "%s: %s. %s\r\n", s.ID, s.Status, s.Summary)
		for _, st := range s.Steps {
			fmt.Fprintf(&b, "  %s: %s %d мс %s %s\r\n", st.ID, st.Status, st.MS, st.Code, st.Detail)
		}
	}
	b.WriteString("\r\n== Журнал ==\r\n")
	b.WriteString(logReportText(version, now, logs))
	return b.String()
}

func (a *App) problemReport() string {
	return problemReportText(appVersion, appBuild, time.Now(), a.problemVerdicts(), a.GetDiagnostics(), a.reportServiceDiagnostics(), a.engine.logHistory())
}

// SaveProblemReport сохраняет отчёт по последней проверке. Пустой путь без
// ошибки — диалог закрыт без выбора.
func (a *App) SaveProblemReport() (string, error) {
	path, err := wr.SaveFileDialog(a.ctx, wr.SaveDialogOptions{Title: "Сохранить отчёт", DefaultFilename: "Evasion-report-" + time.Now().Format("20060102-150405") + ".txt", Filters: []wr.FileFilter{{DisplayName: "Текст (*.txt)", Pattern: "*.txt"}}})
	if err != nil || path == "" {
		return "", err
	}
	if filepath.Ext(path) == "" {
		path += ".txt"
	}
	if err := os.WriteFile(path, []byte(a.problemReport()), 0o644); err != nil {
		return "", fmt.Errorf("не удалось сохранить отчёт: %w", err)
	}
	return path, nil
}

// CopyProblemReport кладёт отчёт в буфер обмена.
func (a *App) CopyProblemReport() error {
	if err := wr.ClipboardSetText(a.ctx, a.problemReport()); err != nil {
		return fmt.Errorf("не удалось скопировать отчёт: %w", err)
	}
	return nil
}
