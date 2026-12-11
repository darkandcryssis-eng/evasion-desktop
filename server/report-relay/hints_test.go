package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestASNHintsSubmitAndQueryRanked(t *testing.T) {
	r, err := newRelay(nil, nil, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.db.Close()
	r.geo = func(ip net.IP) location {
		return location{ASN: 12389, ISP: "Rostelecom", Country: "RU"}
	}
	h := r.routes()

	submit := func(service, strat string, ok bool, wantStatus int) {
		body, _ := json.Marshal(hintSubmission{Service: service, Strategy: strat, OK: ok})
		req := httptest.NewRequest(http.MethodPost, "/v1/hints", bytes.NewReader(body))
		req.RemoteAddr = "203.0.113.10:54321"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != wantStatus {
			t.Fatalf("submit %s/%s: status=%d want %d body=%s", service, strat, w.Code, wantStatus, w.Body.String())
		}
	}

	submit("youtube", "hostfakesplit", true, http.StatusAccepted)
	submit("youtube", "hostfakesplit", true, http.StatusAccepted)
	submit("youtube", "hostfakesplit", true, http.StatusAccepted)
	submit("youtube", "split", true, http.StatusAccepted)
	submit("youtube", "split", false, http.StatusAccepted)
	submit("youtube", "split", false, http.StatusAccepted)
	submit("invalid-svc", "split", true, http.StatusBadRequest)

	req := httptest.NewRequest(http.MethodGet, "/v1/hints?service=youtube", nil)
	req.RemoteAddr = "203.0.113.99:40000"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("query status=%d body=%s", w.Code, w.Body.String())
	}
	var resp struct {
		OK     bool      `json:"ok"`
		ASN    uint      `json:"asn"`
		Region string    `json:"region"`
		Hints  []hintRow `json:"hints"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.ASN != 12389 || resp.Region != "RU" || len(resp.Hints) != 2 {
		t.Fatalf("unexpected query resp: %+v", resp)
	}
	if resp.Hints[0].Strategy != "hostfakesplit" || resp.Hints[0].OK != 3 {
		t.Fatalf("expected hostfakesplit ranked #1, got %+v", resp.Hints)
	}
}

func TestReportEventIDIdempotency(t *testing.T) {
	r, err := newRelay(nil, nil, t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.db.Close()

	if _, ok := r.lookupEventID(t.Context(), "deadbeef12345678"); ok {
		t.Fatal("unexpected event_id hit before recording")
	}
	r.recordEventID(t.Context(), "deadbeef12345678", "abc123")
	fp, ok := r.lookupEventID(t.Context(), "deadbeef12345678")
	if !ok || fp != "abc123" {
		t.Fatalf("lookupEventID got (%q, %v) want (abc123, true)", fp, ok)
	}
}
