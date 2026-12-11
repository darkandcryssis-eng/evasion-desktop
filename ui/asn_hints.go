package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// asnHintOutcome is the strictly anonymous payload sent ONLY when the user has
// opted into error reports/telemetry. It contains NO IP, NO SNI, NO URL, NO
// media ID, and NO install ID — only coarse service + strategy + ok/fail.
type asnHintOutcome struct {
	Service  string `json:"service"`
	Strategy string `json:"strategy"`
	OK       bool   `json:"ok"`
}

// ASNStrategyHint is one ranked strategy recommendation returned by report-relay
// for the caller's coarse (ASN, region, service) bucket.
type ASNStrategyHint struct {
	Strategy string  `json:"strategy"`
	OK       int     `json:"ok"`
	Fail     int     `json:"fail"`
	Score    float64 `json:"score"`
}

func hintsEndpointFrom(reportURL string) string {
	u, err := url.Parse(reportURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return ""
	}
	u.Path = "/v1/hints"
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

// SubmitASNHint sends an anonymous strategy outcome ONLY when the user enabled
// reports consent. Safe no-op otherwise.
func (r *autoReporter) SubmitASNHint(ctx context.Context, service, strategy string, ok bool) error {
	if r == nil || !r.state().Enabled {
		return nil
	}
	service = strings.ToLower(strings.TrimSpace(service))
	strategy = strings.TrimSpace(strategy)
	if service == "" || strategy == "" {
		return errors.New("empty hint service or strategy")
	}
	ep := hintsEndpointFrom(r.endpoint)
	if ep == "" {
		return nil
	}
	body, err := json.Marshal(asnHintOutcome{Service: service, Strategy: strategy, OK: ok})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Evasion/"+safeVersion(appVersion))
	resp, err := noRedirect(r.client).Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return errors.New("hints endpoint rejected submission")
	}
	return nil
}

// FetchASNHints queries ranked cold-start strategy hints for the user's coarse
// ISP ASN and service. Opt-in only (gated on reports consent).
func (r *autoReporter) FetchASNHints(ctx context.Context, service string) ([]ASNStrategyHint, error) {
	if r == nil || !r.state().Enabled {
		return nil, nil
	}
	service = strings.ToLower(strings.TrimSpace(service))
	if service == "" {
		return nil, nil
	}
	ep := hintsEndpointFrom(r.endpoint)
	if ep == "" {
		return nil, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep+"?service="+url.QueryEscape(service), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Evasion/"+safeVersion(appVersion))
	resp, err := noRedirect(r.client).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil
	}
	var out struct {
		Hints []ASNStrategyHint `json:"hints"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&out); err != nil {
		return nil, err
	}
	return out.Hints, nil
}
