package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const heartbeatInterval = 5 * time.Minute
const heartbeatTimeout = 4 * time.Second

func heartbeatInstallID(dir string) (string, error) {
	path := filepath.Join(dir, "heartbeat-id")
	b, err := os.ReadFile(path)
	if err == nil {
		if decoded, err := hex.DecodeString(string(b)); err == nil && len(decoded) == 16 && string(b) == strings.ToLower(string(b)) {
			return string(b), nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	var random [16]byte
	rand.Read(random[:])
	id := hex.EncodeToString(random[:])
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, "heartbeat-id-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(id)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return "", err
	}
	return id, os.Rename(f.Name(), path)
}

func (r *autoReporter) heartbeatLoop(ctx context.Context, interval time.Duration) {
	if !validReportEndpoint(r.endpoint) {
		return
	}
	endpoint, _ := url.Parse(r.endpoint)
	endpoint.Path, endpoint.RawPath = strings.TrimSuffix(endpoint.Path, "/report")+"/heartbeat", ""
	endpoint.RawQuery, endpoint.Fragment, endpoint.ForceQuery = "", "", false
	client := noRedirect(r.client)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var id string
	for ctx.Err() == nil {
		r.sendHeartbeat(ctx, client, endpoint.String(), &id)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (r *autoReporter) sendHeartbeat(ctx context.Context, client *http.Client, endpoint string, id *string) {
	r.mu.Lock()
	if !r.settings.Enabled || ctx.Err() != nil {
		r.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	r.heartbeatCancel = cancel
	r.mu.Unlock()
	defer func() {
		cancel()
		r.mu.Lock()
		r.heartbeatCancel = nil
		r.mu.Unlock()
	}()
	if *id == "" {
		if saved, err := heartbeatInstallID(r.dir); err == nil {
			*id = saved
		}
	}
	if *id != "" && ctx.Err() == nil {
		postHeartbeat(ctx, client, endpoint, *id)
	}
}

func postHeartbeat(ctx context.Context, client *http.Client, endpoint, id string) {
	body, _ := json.Marshal(struct {
		InstallID string `json:"install_id"`
		Version   string `json:"version"`
		OS        string `json:"os"`
	}{id, reportVersion(appVersion), runtime.GOOS})
	ctx, cancel := context.WithTimeout(ctx, heartbeatTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
}
