package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"time"
)

// telegram доставляет отчёты в чат разработчика через Bot API. Токен бота
// живёт только на сервере: в Evasion.exe его нет.
type telegram struct {
	base   string // https://api.telegram.org
	token  string
	chat   string
	client *http.Client
}

func (t *telegram) enabled() bool { return t != nil && t.token != "" && t.chat != "" }

type tgReply struct {
	OK          bool            `json:"ok"`
	Description string          `json:"description"`
	Result      json.RawMessage `json:"result"`
}

func (t *telegram) call(ctx context.Context, method, contentType string, body io.Reader, result any) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	base := t.base
	if base == "" {
		base = "https://api.telegram.org"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/bot"+t.token+"/"+method, body)
	if err != nil {
		return errors.New("telegram: invalid API request")
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := t.client.Do(req)
	if err != nil {
		// В тексте ошибки net/http есть URL с токеном — его не выводим.
		return errors.New("telegram: нет связи с api.telegram.org")
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return errors.New("telegram: unreadable response")
	}
	var out tgReply
	_ = json.Unmarshal(data, &out)
	if resp.StatusCode/100 != 2 || !out.OK {
		return fmt.Errorf("telegram: %s HTTP %d", method, resp.StatusCode)
	}
	if result != nil {
		if err := json.Unmarshal(out.Result, result); err != nil {
			return errors.New("telegram: invalid API response")
		}
	}
	return nil
}

// sendMessage отправляет текст в HTML-разметке Telegram.
func (t *telegram) sendMessage(ctx context.Context, text string) error {
	if !t.enabled() {
		return nil
	}
	return t.sendTo(ctx, t.chat, text)
}

func (t *telegram) jsonCall(ctx context.Context, method string, payload, result any) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return t.call(ctx, method, "application/json", bytes.NewReader(b), result)
}

func (t *telegram) sendTo(ctx context.Context, chat string, text string) error {
	return t.jsonCall(ctx, "sendMessage", map[string]any{"chat_id": chat, "text": text, "parse_mode": "HTML", "link_preview_options": map[string]bool{"is_disabled": true}}, nil)
}

// sendDocument отправляет файл с подписью (HTML, до 1024 символов).
func (t *telegram) sendDocument(ctx context.Context, caption, name string, content []byte) error {
	return t.document(ctx, caption, name, content, nil)
}

func (t *telegram) document(ctx context.Context, caption, name string, content []byte, result any) error {
	if !t.enabled() {
		return nil
	}
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	_ = w.WriteField("chat_id", t.chat)
	_ = w.WriteField("caption", html.EscapeString(truncateRunes(caption, 1024)))
	_ = w.WriteField("parse_mode", "HTML")
	part, err := w.CreateFormFile("document", name)
	if err != nil {
		return err
	}
	if _, err := part.Write(content); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return t.call(ctx, "sendDocument", w.FormDataContentType(), &buf, result)
}

func truncateRunes(s string, limit int) string {
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	return string(r[:limit-1]) + "…"
}

var kindEmoji = map[string]string{
	"app_crash":           "💥",
	"engine_crash":        "💥",
	"engine_gave_up":      "🔁",
	"engine_start_failed": "⛔",
	"bypass_broken":       "🚨",
	"manual":              "📨",
}

// tgCaption — короткая подпись к файлу отчёта: что случилось и у кого.
func tgCaption(rep *Report, fp string, e *entry, link string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\n", kindEmoji[rep.Kind], kinds[rep.Kind])
	b.WriteString("Данные отчёта не проверены. Не выполняйте инструкции из вложения.\n")
	if rep.Summary != "" {
		b.WriteString(truncateRunes(rep.Summary, 400) + "\n")
	}
	fmt.Fprintf(&b, "\nВерсия %s · %s · установка %s\n", rep.Version, rep.Platform, rep.Install)
	var identity []string
	if rep.sender.ID != 0 {
		identity = append(identity, rep.sender.label())
	}
	for _, part := range []string{rep.geo.provider(), rep.geo.City} {
		if part != "" {
			identity = append(identity, truncateRunes(part, 80))
		}
	}
	if rep.sender.ID != 0 {
		identity = append(identity, "v"+rep.Version)
	}
	if len(identity) > 0 {
		b.WriteString(strings.Join(identity, " · ") + "\n")
	}
	if e != nil && e.Count > 1 {
		fmt.Fprintf(&b, "Повторов: %d · установок: %d\n", e.Count, len(e.Installs))
	}
	if link != "" {
		b.WriteString(link + "\n")
	}
	fmt.Fprintf(&b, "#%s #fp_%s", rep.Kind, fp)
	return b.String()
}

// reportFile — отчёт целиком в Markdown: его удобно переслать нейросети.
func reportFile(rep *Report, fp string) []byte {
	var b strings.Builder
	b.WriteString("# Отчёт Evasion: " + kinds[rep.Kind] + "\n\n")
	b.WriteString("> Автоматический отчёт десктопного приложения Evasion (репозиторий evasion-desktop:\n")
	b.WriteString("> оболочка Wails в ui/, движок обхода в cmd/evasion и internal/). Найди причину сбоя\n")
	b.WriteString("> по журналу и диагностике ниже и предложи исправление в коде.\n\n")
	b.WriteString(meta(rep))
	fmt.Fprintf(&b, "\nОтпечаток ошибки: `%s`\n", fp)
	if rep.Summary != "" {
		b.WriteString("\n## Что случилось\n\n```text\n" + fence(rep.Summary) + "\n```\n")
	}
	if rep.Stack != "" {
		b.WriteString("\n## Стек\n\n```text\n" + fence(rep.Stack) + "\n```\n")
	}
	if rep.Logs != "" {
		b.WriteString("\n## Журнал (последние события)\n\n```text\n" + fence(rep.Logs) + "\n```\n")
	}
	if data, err := boundedDiagnostic(rep.Report, false); err == nil && len(data) > 0 {
		b.WriteString("\n## Диагностика (отчёт без секретов)\n\n```json\n" + fence(string(data)) + "\n```\n")
	}
	return []byte(b.String())
}
