package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestReportTelegramLinkAndSigning(t *testing.T) {
	const claim = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const token = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	now := time.Unix(1795860000, 0)
	checks := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/v1/telegram/start":
			w.WriteHeader(201)
			fmt.Fprintf(w, `{"url":"https://t.me/TestReportBot?start=%s","claim":%q}`, token, claim)
		case "/v1/telegram/claim":
			if req.Header.Get("Authorization") != "Bearer "+claim {
				t.Error("wrong claim authorization")
			}
			checks++
			if checks == 1 {
				w.WriteHeader(202)
				return
			}
			fmt.Fprintf(w, `{"name":"@alice","token":%q}`, token)
		case "/v1/report":
			payload, _ := io.ReadAll(req.Body)
			sign := req.Header.Get("X-Evasion-Signature")
			if string(payload) == "signed" {
				pieces := strings.Split(sign, ":")
				mac := hmac.New(sha256.New, []byte(token))
				fmt.Fprintf(mac, "%d\nsigned", now.Unix())
				keyID := sha256.Sum256([]byte(token))
				if len(pieces) != 3 || pieces[0] != hex.EncodeToString(keyID[:]) || pieces[1] != "1795860000" || pieces[2] != hex.EncodeToString(mac.Sum(nil)) {
					t.Errorf("wrong signature: %q", sign)
				}
			} else if sign != "" {
				t.Error("unlinked report was signed")
			}
			w.WriteHeader(202)
		case "/v1/telegram/unlink":
			if req.Header.Get("Authorization") != "Bearer "+token {
				t.Error("wrong unlink authorization")
			}
			w.WriteHeader(204)
		default:
			t.Errorf("unexpected path: %s", req.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	ctx := context.Background()
	dir := t.TempDir()
	open := func() *autoReporter {
		r := newAutoReporter(dir, server.URL+"/v1/report")
		r.client = server.Client()
		r.now = func() time.Time { return now }
		return r
	}
	r := open()
	if _, err := r.startTelegramLink(ctx); err != nil {
		t.Fatal(err)
	}
	if state, err := r.pollTelegramLink(ctx); err != nil || !state.Pending {
		t.Fatalf("pending: %+v %v", state, err)
	}
	if state, err := r.pollTelegramLink(ctx); err != nil || state.Pending || state.Name != "@alice" {
		t.Fatalf("linked: %+v %v", state, err)
	}
	r = open()
	if got := r.telegramStateLocked(); got.Name != "@alice" || got.Pending {
		t.Fatalf("link not reloaded: %+v", got)
	}
	if status, err := r.post(ctx, []byte("signed")); err != nil || status != 202 {
		t.Fatalf("signed report: %d %v", status, err)
	}
	if err := r.unlinkTelegram(ctx); err != nil {
		t.Fatal(err)
	}
	r = open()
	if got := r.telegramStateLocked(); got.Name != "" || got.Pending {
		t.Fatalf("link not removed: %+v", got)
	}
	if status, err := r.post(ctx, []byte("anonymous")); err != nil || status != 202 {
		t.Fatalf("unlinked report: %d %v", status, err)
	}
}
