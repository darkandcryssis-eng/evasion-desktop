package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBrowserMusicExtensionPages(t *testing.T) {
	for browser, want := range map[string]string{
		"chrome": "chrome://extensions/",
		"edge":   "edge://extensions/",
		"yandex": "browser://extensions/",
		"opera":  "opera://extensions/",
	} {
		if got := musicBrowserTargets[browser].url; got != want {
			t.Errorf("%s URL = %q, want %q", browser, got, want)
		}
	}
}

func TestBrowserMusicUnpackKeepsTokenAndRefreshesAssets(t *testing.T) {
	dir := t.TempDir()
	first, err := unpackMusicExtension(dir)
	if err != nil || len(first.Token) != 64 {
		t.Fatalf("unpack error %v or invalid token length", err)
	}
	path := filepath.Join(dir, "page.js")
	if err := os.WriteFile(path, []byte("outdated"), 0600); err != nil {
		t.Fatal(err)
	}
	second, err := unpackMusicExtension(dir)
	if err != nil || second != first {
		t.Fatalf("unpack error %v or token changed", err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) == "outdated" {
		t.Fatalf("extension file not refreshed: %v", err)
	}
}

func TestBrowserMusicStatusRequiresLocalHostAndToken(t *testing.T) {
	m := new(browserMusic)
	enabled := false
	handle := m.handler("local-key", func() bool { return enabled })
	check := func(host, token string, code int, body string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "http://"+host+"/music/status", nil)
		req.Header.Set("X-Evasion-Music", token)
		out := httptest.NewRecorder()
		handle(out, req)
		if out.Code != code || !strings.Contains(out.Body.String(), body) {
			t.Fatalf("status: %d %q", out.Code, out.Body.String())
		}
	}
	check("example.org", "local-key", 404, "not found")
	check(musicBrowserHost, "", 404, "not found")
	if !m.lastPing.IsZero() {
		t.Fatal("unauthenticated request marked extension as connected")
	}
	check(musicBrowserHost, "local-key", 200, "\"enabled\":false")
	enabled = true
	check(musicBrowserHost, "local-key", 200, "\"enabled\":true")
	if m.lastPing.IsZero() {
		t.Fatal("valid request did not mark extension as connected")
	}
}
