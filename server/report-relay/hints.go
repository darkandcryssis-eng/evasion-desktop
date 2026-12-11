package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

var (
	hintStrategyRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
	hintServices   = map[string]bool{
		"youtube":   true,
		"discord":   true,
		"instagram": true,
		"telegram":  true,
	}
)

const (
	hintRetention = 30 * 24 * time.Hour
	maxHintBody   = 1024
)

type hintSubmission struct {
	Service  string `json:"service"`
	Strategy string `json:"strategy"`
	OK       bool   `json:"ok"`
}

type hintRow struct {
	Strategy string  `json:"strategy"`
	OK       int     `json:"ok"`
	Fail     int     `json:"fail"`
	Score    float64 `json:"score"`
}

func (r *relay) lookupEventID(ctx context.Context, eventID string) (string, bool) {
	if r.db == nil || eventID == "" {
		return "", false
	}
	var fp string
	err := r.db.QueryRowContext(ctx, `SELECT fingerprint FROM report_events WHERE event_id = ?`, eventID).Scan(&fp)
	return fp, err == nil && fp != ""
}

func (r *relay) recordEventID(ctx context.Context, eventID, fp string) {
	if r.db == nil || eventID == "" || fp == "" {
		return
	}
	now := r.now().Unix()
	_, _ = r.db.ExecContext(ctx, `INSERT OR IGNORE INTO report_events (event_id, fingerprint, received) VALUES (?, ?, ?)`, eventID, fp, now)
	cutoff := r.now().Add(-7 * 24 * time.Hour).Unix()
	_, _ = r.db.ExecContext(ctx, `DELETE FROM report_events WHERE received < ?`, cutoff)
}

// handleHintSubmit records an anonymous (ASN, region, service, strategy)
// outcome. Client IP is used only in-memory for coarse GeoIP ASN lookup and is
// never stored; no SNI, URL, media ID, or install ID is accepted or persisted.
func (r *relay) handleHintSubmit(w http.ResponseWriter, req *http.Request) {
	ip := r.clientIP(req)
	now := r.now()
	if !r.heartbeatLimit.allow(ip, now) {
		retryLater(w, r.heartbeatLimit.window, "rate limited")
		return
	}
	body, ok := readRequestBody(w, req, maxHintBody)
	if !ok {
		return
	}
	var sub hintSubmission
	if json.Unmarshal(body, &sub) != nil {
		reply(w, http.StatusBadRequest, "bad json")
		return
	}
	sub.Service = strings.ToLower(strings.TrimSpace(sub.Service))
	sub.Strategy = strings.TrimSpace(sub.Strategy)
	if !hintServices[sub.Service] || !hintStrategyRe.MatchString(sub.Strategy) {
		reply(w, http.StatusBadRequest, "invalid hint")
		return
	}

	var asn uint
	region := "unknown"
	if r.geo != nil {
		loc := r.geo(net.ParseIP(ip))
		asn = loc.ASN
		if loc.Country != "" {
			region = strings.ToUpper(loc.Country)
		}
	}

	okInc, failInc := 0, 1
	if sub.OK {
		okInc, failInc = 1, 0
	}
	if r.db != nil {
		_, err := r.db.ExecContext(req.Context(), `
			INSERT INTO asn_strategy_hints (asn, region, service, strategy, ok_count, fail_count, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(asn, region, service, strategy) DO UPDATE SET
				ok_count = ok_count + excluded.ok_count,
				fail_count = fail_count + excluded.fail_count,
				updated_at = excluded.updated_at
		`, int(asn), region, sub.Service, sub.Strategy, okInc, failInc, now.Unix())
		if err != nil {
			reply(w, http.StatusInternalServerError, "storage error")
			return
		}
	}
	reply(w, http.StatusAccepted, "recorded")
}

// handleHintQuery returns top ranked strategy hints for the caller's coarse
// (ASN, region) and requested service.
func (r *relay) handleHintQuery(w http.ResponseWriter, req *http.Request) {
	ip := r.clientIP(req)
	now := r.now()
	if !r.heartbeatLimit.allow(ip, now) {
		retryLater(w, r.heartbeatLimit.window, "rate limited")
		return
	}
	service := strings.ToLower(strings.TrimSpace(req.URL.Query().Get("service")))
	if !hintServices[service] {
		reply(w, http.StatusBadRequest, "invalid service")
		return
	}
	var asn uint
	region := "unknown"
	if r.geo != nil {
		loc := r.geo(net.ParseIP(ip))
		asn = loc.ASN
		if loc.Country != "" {
			region = strings.ToUpper(loc.Country)
		}
	}

	var hints []hintRow
	if r.db != nil {
		cutoff := now.Add(-hintRetention).Unix()
		rows, err := r.db.QueryContext(req.Context(), `
			SELECT strategy, ok_count, fail_count
			FROM asn_strategy_hints
			WHERE asn = ? AND region = ? AND service = ? AND updated_at >= ?
		`, int(asn), region, service, cutoff)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var h hintRow
				if rows.Scan(&h.Strategy, &h.OK, &h.Fail) == nil {
					// Laplace-smoothed success rate avoids 1/1 over-ranking a 50/52 winner.
					h.Score = float64(h.OK+1) / float64(h.OK+h.Fail+2)
					hints = append(hints, h)
				}
			}
		}
	}
	sort.Slice(hints, func(i, j int) bool {
		if hints[i].Score != hints[j].Score {
			return hints[i].Score > hints[j].Score
		}
		return hints[i].OK > hints[j].OK
	})
	if len(hints) > 10 {
		hints = hints[:10]
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":      true,
		"asn":     asn,
		"region":  region,
		"service": service,
		"hints":   hints,
	})
}
