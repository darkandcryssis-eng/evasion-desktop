package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	wr "github.com/wailsapp/wails/v2/pkg/runtime"
)

var (
	telegramReportToken      = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	telegramReportBot        = regexp.MustCompile(`^/[A-Za-z0-9_]{5,32}$`)
	auditReportVersion       = regexp.MustCompile(`^\d{1,4}\.\d{1,4}\.\d{1,6}-audit-[0-9a-f]{7,12}$`)
	errReportLinkUnavailable = errors.New("привязка Telegram недоступна")
)

type ReportTelegramState struct {
	Name    string `json:"name"`
	Pending bool   `json:"pending"`
}

type reportTelegramLink struct {
	Name  string `json:"name"`
	Token string `json:"token"`
}

func reportVersion(v string) string {
	if auditReportVersion.MatchString(v) {
		return v
	}
	return safeVersion(v)
}

func reportSignature(token string, now time.Time, body []byte) string {
	id := sha256.Sum256([]byte(token))
	mac := hmac.New(sha256.New, []byte(token))
	fmt.Fprintln(mac, now.Unix())
	_, _ = mac.Write(body)
	return fmt.Sprintf("%x:%d:%x", id, now.Unix(), mac.Sum(nil))
}

func noRedirect(client *http.Client) *http.Client {
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return errors.New("report endpoint redirected") }
	return &c
}

func (r *autoReporter) telegramPath() string { return filepath.Join(r.dir, "telegram.link") }

func (r *autoReporter) loadTelegramLink() {
	b, err := os.ReadFile(r.telegramPath())
	if err != nil || len(b) == 0 || len(b) > 8192 {
		return
	}
	data, err := unprotectReportLink(b)
	var link reportTelegramLink
	if err == nil && json.Unmarshal(data, &link) == nil && telegramReportToken.MatchString(link.Token) && link.Name != "" {
		r.link = link
	}
}

func (r *autoReporter) saveTelegramLink(link reportTelegramLink) error {
	plain, err := json.Marshal(link)
	if err != nil {
		return err
	}
	data, err := protectReportLink(plain)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(r.dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(r.dir, "telegram-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), r.telegramPath())
}

func (r *autoReporter) linkRequest(ctx context.Context, operation, token string, body []byte, out any) (int, error) {
	endpoint, err := url.Parse(r.endpoint)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" {
		return 0, errReportLinkUnavailable
	}
	endpoint.Path, endpoint.RawPath = strings.TrimSuffix(endpoint.Path, "/report")+"/telegram/"+operation, ""
	endpoint.RawQuery, endpoint.Fragment = "", ""
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return 0, errReportLinkUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := noRedirect(r.client).Do(req)
	if err != nil {
		return 0, errReportLinkUnavailable
	}
	defer resp.Body.Close()
	if (resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusOK) && out != nil {
		if json.NewDecoder(io.LimitReader(resp.Body, 2048)).Decode(out) != nil {
			return resp.StatusCode, errReportLinkUnavailable
		}
	}
	return resp.StatusCode, nil
}

func (r *autoReporter) startTelegramLink(ctx context.Context) (string, error) {
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	if r.link.Token != "" {
		return "", errors.New("сначала отвяжите текущий аккаунт")
	}
	r.mu.Lock()
	install := r.settings.Install
	r.mu.Unlock()
	body, _ := json.Marshal(map[string]string{"install": install})
	var out struct{ URL, Claim string }
	status, err := r.linkRequest(ctx, "start", "", body, &out)
	if err != nil || status != http.StatusCreated || !telegramReportToken.MatchString(out.Claim) {
		return "", errReportLinkUnavailable
	}
	link, err := url.Parse(out.URL)
	if err != nil || link.Scheme != "https" || link.Host != "t.me" || link.User != nil ||
		link.Fragment != "" || !telegramReportBot.MatchString(link.Path) ||
		!telegramReportToken.MatchString(link.Query().Get("start")) {
		return "", errReportLinkUnavailable
	}
	r.claim = out.Claim
	return link.String(), nil
}

func (r *autoReporter) telegramStateLocked() ReportTelegramState {
	return ReportTelegramState{Name: r.link.Name, Pending: r.claim != ""}
}

func (r *autoReporter) pollTelegramLink(ctx context.Context) (ReportTelegramState, error) {
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	if r.claim == "" {
		return r.telegramStateLocked(), nil
	}
	var link reportTelegramLink
	status, err := r.linkRequest(ctx, "claim", r.claim, nil, &link)
	switch {
	case err != nil:
		return r.telegramStateLocked(), err
	case status == http.StatusNotFound:
		r.claim = ""
		return r.telegramStateLocked(), errors.New("срок действия кода истёк; начните привязку заново")
	case status == http.StatusAccepted:
		return r.telegramStateLocked(), nil
	case status != http.StatusOK || !telegramReportToken.MatchString(link.Token) || link.Name == "":
		return r.telegramStateLocked(), errReportLinkUnavailable
	}
	r.claim = ""
	if err := r.saveTelegramLink(link); err != nil {
		_, _ = r.linkRequest(ctx, "unlink", link.Token, nil, nil)
		return r.telegramStateLocked(), errors.New("не удалось сохранить привязку Telegram")
	}
	r.link = link
	return r.telegramStateLocked(), nil
}

func (r *autoReporter) unlinkTelegram(ctx context.Context) error {
	r.sendMu.Lock()
	defer r.sendMu.Unlock()
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	if r.link.Token != "" {
		status, err := r.linkRequest(ctx, "unlink", r.link.Token, nil, nil)
		if err != nil || status != http.StatusNoContent {
			return errors.New("не удалось отвязать Telegram; попробуйте ещё раз")
		}
		if err := os.Remove(r.telegramPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return errors.New("не удалось удалить локальную привязку Telegram")
		}
		r.link = reportTelegramLink{}
	}
	r.claim = ""
	return nil
}

func (a *App) GetReportTelegram() ReportTelegramState {
	if a.reports == nil {
		return ReportTelegramState{}
	}
	a.reports.linkMu.Lock()
	defer a.reports.linkMu.Unlock()
	return a.reports.telegramStateLocked()
}

func (a *App) StartReportTelegram() (ReportTelegramState, error) {
	if a.reports == nil || a.ctx == nil {
		return ReportTelegramState{}, errReportLinkUnavailable
	}
	link, err := a.reports.startTelegramLink(a.ctx)
	if err != nil {
		return a.GetReportTelegram(), err
	}
	wr.BrowserOpenURL(a.ctx, link)
	return a.GetReportTelegram(), nil
}

func (a *App) PollReportTelegram() (ReportTelegramState, error) {
	if a.reports == nil || a.ctx == nil {
		return ReportTelegramState{}, errReportLinkUnavailable
	}
	return a.reports.pollTelegramLink(a.ctx)
}

func (a *App) UnlinkReportTelegram() (ReportTelegramState, error) {
	if a.reports == nil || a.ctx == nil {
		return ReportTelegramState{}, errReportLinkUnavailable
	}
	err := a.reports.unlinkTelegram(a.ctx)
	return a.GetReportTelegram(), err
}
