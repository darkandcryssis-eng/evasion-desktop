package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMobileAllowlistStatusRequiresFreshEngineSample(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "state", "mobile-allowlist.json")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, tc := range []struct {
		at     time.Time
		pid    int
		active bool
		want   string
	}{
		{now, 10, true, "mobile_allowlist"},
		{now, 10, false, "waiting"},
		{now.Add(-2 * time.Minute), 10, true, "waiting"},
		{now, 20, true, "waiting"},
	} {
		b, err := json.Marshal(map[string]any{"pid": tc.pid, "at": tc.at, "active": tc.active})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		if v := readYouTubeHealth(base, 10, true, now); v.Phase != tc.want {
			t.Fatalf("phase=%s, want %s", v.Phase, tc.want)
		}
	}
}

func TestYouTubeHealthRequiresCurrentPIDAndFreshState(t *testing.T) {
	base := t.TempDir()
	os.Mkdir(filepath.Join(base, "state"), 0700)
	path := filepath.Join(base, "state", "youtube-health.json")
	now := time.Now().UTC()
	write := func(pid int, at time.Time) {
		b, _ := json.Marshal(map[string]any{"pid": pid, "at": at, "phase": "healthy", "profile": "fake-split", "checks": []YouTubeCheck{{Target: "site", Stage: "http", OK: true, Code: 204}}})
		os.WriteFile(path, b, 0600)
	}
	write(123, now)
	if v := readYouTubeHealth(base, 123, true, now); !v.Fresh || v.Profile != "fake-split" || len(v.Checks) != 1 {
		t.Fatal(v)
	}
	for _, tc := range []struct {
		pid int
		at  time.Time
	}{{124, now}, {123, now.Add(-6 * time.Minute)}, {123, now.Add(2 * time.Minute)}} {
		write(tc.pid, tc.at)
		if v := readYouTubeHealth(base, 123, true, now); v.Fresh || v.Phase != "waiting" {
			t.Fatal("stale/wrong process health used", v)
		}
	}
	write(123, now)
	if v := readYouTubeHealth(base, 123, false, now); v.Fresh || v.Phase != "stopped" {
		t.Fatal("stopped engine claimed healthy", v)
	}
}
func TestYouTubeHealthReportHasNoFreeText(t *testing.T) {
	v := sanitizeYouTubeHealth(YouTubeHealthView{Phase: "PRIVATE-TOKEN", Profile: "https://private.example/key", Switches: -1, Failures: 99999999, Checks: []YouTubeCheck{{Target: "PRIVATE-TOKEN", Stage: "tls"}, {Target: "site", Stage: "PRIVATE-TOKEN", MS: 9999999, Code: 9999}, {Target: "site", Stage: "http"}}})
	b, _ := json.Marshal(v)
	if strings.Contains(string(b), "PRIVATE-TOKEN") || strings.Contains(string(b), "private.example") || v.Switches != 0 || v.Failures != 1000000 || len(v.Checks) != 1 || v.Checks[0].MS != 60000 || v.Checks[0].Code != 599 {
		t.Fatal("unsafe YouTube report", string(b))
	}
}

func TestYouTubeHealthRequiresObservedVideoServerForHealthyStatus(t *testing.T) {
	for _, phase := range []string{"healthy", "recovered", "awaiting_media"} {
		v := sanitizeYouTubeHealth(YouTubeHealthView{Phase: phase})
		if v.Phase != "awaiting_media" {
			t.Fatal("unobserved video server reported healthy", v)
		}
	}
	if v := sanitizeYouTubeHealth(YouTubeHealthView{Phase: "healthy", MediaObserved: true}); v.Phase != "healthy" {
		t.Fatal("actual video check was lost", v)
	}
}

func TestYouTubeHealthKeepsOnlyKnownDNSReasons(t *testing.T) {
	v := sanitizeYouTubeHealth(YouTubeHealthView{Phase: "dns_error", Checks: []YouTubeCheck{
		{Target: "site", Stage: "dns", DNS: "not_found"},
		{Target: "image", Stage: "dns", DNS: "private server address"},
		{Target: "media_transport", Stage: "tls", DNS: "timeout"},
	}})
	if v.Phase != "dns_error" || v.Checks[0].DNS != "not_found" || v.Checks[1].DNS != "" || v.Checks[2].DNS != "" {
		t.Fatalf("Unexpected DNS diagnostics: %+v", v)
	}
}

// Автоподбор может мигать между «unavailable» и «healthy»: сторож видит срез и
// без времени последней успешной проверки слал бы ложный отчёт «не работает».
func TestYouTubeUnavailableRightAfterHealthyIsNotABreakage(t *testing.T) {
	base := t.TempDir()
	os.Mkdir(filepath.Join(base, "state"), 0700)
	now := time.Now().UTC()
	write := func(healthyAt time.Time) YouTubeHealthView {
		raw := map[string]any{"pid": 7, "at": now, "phase": "unavailable", "profile": "fake-multisplit", "mediaObserved": true}
		if !healthyAt.IsZero() {
			raw["healthyAt"] = healthyAt
		}
		b, _ := json.Marshal(raw)
		os.WriteFile(filepath.Join(base, "state", "youtube-health.json"), b, 0600)
		return readYouTubeHealth(base, 7, true, now)
	}
	if v := write(now.Add(-40 * time.Second)); v.Phase != "unavailable" || !youTubeRecentlyHealthy(v, now) {
		t.Fatalf("recent success must keep the watcher quiet: %+v", v)
	}
	if v := write(now.Add(-5 * time.Minute)); youTubeRecentlyHealthy(v, now) {
		t.Fatalf("an old success must not hide a real breakage: %+v", v)
	}
	if v := write(time.Time{}); youTubeRecentlyHealthy(v, now) || v.HealthyAt != "" {
		t.Fatalf("no success yet means no grace: %+v", v)
	}
}
