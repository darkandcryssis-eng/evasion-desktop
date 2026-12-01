package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"time"
)

const heartbeatRetention = 30 * 24 * time.Hour

var heartbeatID = regexp.MustCompile(`^[0-9a-f]{32}$`)

func (r *relay) handleHeartbeat(w http.ResponseWriter, req *http.Request) {
	now := r.now()
	if !r.heartbeatLimit.allow(r.clientIP(req), now) {
		retryLater(w, r.heartbeatLimit.window, "rate limited")
		return
	}
	body, ok := readRequestBody(w, req, 512)
	if !ok {
		return
	}
	var in struct {
		InstallID string `json:"install_id"`
		Version   string `json:"version"`
		OS        string `json:"os"`
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF ||
		!heartbeatID.MatchString(in.InstallID) || !versionRe.MatchString(in.Version) {
		reply(w, http.StatusBadRequest, "invalid heartbeat")
		return
	}
	switch in.OS {
	case "windows", "linux", "darwin":
	default:
		reply(w, http.StatusBadRequest, "invalid heartbeat")
		return
	}
	hash := sha256.Sum256([]byte(in.InstallID))
	_, err := r.db.ExecContext(req.Context(), `INSERT INTO heartbeats (install_hash, last_seen, version, os)
		VALUES (?, ?, ?, ?) ON CONFLICT (install_hash) DO UPDATE SET
		last_seen = excluded.last_seen, version = excluded.version, os = excluded.os
		WHERE excluded.last_seen >= heartbeats.last_seen`, hash[:], now.Unix(), in.Version, in.OS)
	if err != nil {
		reply(w, http.StatusServiceUnavailable, "heartbeat unavailable")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type activityCounts struct {
	Online, Day, Week int
}

func (r *relay) heartbeatCounts(ctx context.Context, now time.Time) (activityCounts, error) {
	var counts activityCounts
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FILTER (WHERE last_seen >= ?),
		COUNT(*) FILTER (WHERE last_seen >= ?), COUNT(*) FROM heartbeats WHERE last_seen >= ?`,
		now.Add(-10*time.Minute).Unix(), now.Add(-24*time.Hour).Unix(), now.Add(-7*24*time.Hour).Unix(),
	).Scan(&counts.Online, &counts.Day, &counts.Week)
	return counts, err
}
