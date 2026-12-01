package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// github — минимальный клиент REST API: создать задачу, прочитать её
// состояние, добавить комментарий, завести метку.
type github struct {
	base   string // https://api.github.com
	repo   string // owner/name
	token  string
	client *http.Client
}

type apiError struct {
	Status int
}

func (e *apiError) Error() string { return fmt.Sprintf("github: HTTP %d", e.Status) }

func (g *github) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, g.base+"/repos/"+g.repo+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+g.token)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "evasion-report-relay")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return &apiError{Status: resp.StatusCode}
	}
	if out != nil {
		data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return errors.New("github: unreadable response")
		}
		if err := json.Unmarshal(data, out); err != nil {
			return errors.New("github: invalid response")
		}
	}
	return nil
}

type issue struct {
	Number  int    `json:"number"`
	State   string `json:"state"`
	HTMLURL string `json:"html_url"`
}

func (g *github) createIssue(ctx context.Context, title, body string, labels []string) (issue, error) {
	var out issue
	err := g.do(ctx, http.MethodPost, "/issues", map[string]any{"title": title, "body": body, "labels": labels}, &out)
	return out, err
}

func (g *github) getIssue(ctx context.Context, n int) (issue, error) {
	var out issue
	err := g.do(ctx, http.MethodGet, fmt.Sprintf("/issues/%d", n), nil, &out)
	return out, err
}

func (g *github) comment(ctx context.Context, n int, body string) error {
	return g.do(ctx, http.MethodPost, fmt.Sprintf("/issues/%d/comments", n), map[string]any{"body": body}, nil)
}

// ensureLabel заводит метку, если её нет. Ошибки не мешают работе: без
// метки задача всё равно создастся.
func (g *github) ensureLabel(ctx context.Context, name, color string) {
	err := g.do(ctx, http.MethodGet, "/labels/"+url.PathEscape(name), nil, nil)
	if ae, ok := err.(*apiError); ok && ae.Status == http.StatusNotFound {
		_ = g.do(ctx, http.MethodPost, "/labels", map[string]any{"name": name, "color": color}, nil)
	}
}
