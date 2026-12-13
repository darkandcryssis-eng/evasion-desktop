package main

import (
	"context"
	"testing"
	"time"

	"github.com/fitting-1c/evasion/internal/proxy"
)

func mediaOnlyFailed() []youtubeCheck {
	return []youtubeCheck{{Target: "site", OK: true}, {Target: "image", OK: true}, {Target: "media_transport", Stage: "tls"}}
}

// Не открывается только один узел видео, а другой узел на том же профиле
// идёт: узел ставится на паузу, профили не перебираются.
func TestYouTubeDeadMediaNodeIsPausedWithoutProfileScan(t *testing.T) {
	a, _ := recoveryFixture(t)
	dead := a.p.media
	scanned := 0
	a.measure = func(_ context.Context, name string, _ bool) []youtubeCheck {
		if name != "active" {
			scanned++
		}
		return mediaOnlyFailed()
	}
	a.altMedia = func(context.Context, bool) youtubeCheck { return youtubeCheck{Target: "media_transport", OK: true} }
	a.round(t.Context())
	a.round(t.Context())
	if scanned != 0 || !a.lastScan.IsZero() {
		t.Fatalf("из-за одного узла перебирались профили: %d", scanned)
	}
	if host, observed := a.p.mediaHost(); observed || host == dead {
		t.Fatalf("сломанный узел остался целью проверок: %s", host)
	}
	a.p.Select(proxy.ConnMeta{IsClientHello: true, SNI: dead, Host: "192.0.2.1", Port: 443, LocalPort: 45000})
	if host, _ := a.p.mediaHost(); host == dead {
		t.Fatal("плеер вернул сломанный узел в проверки до конца паузы")
	}
	if !a.p.deadMediaInUse(time.Now()) {
		t.Fatal("не видно, что плеер ещё сидит на сломанном узле")
	}
}

// Другой узел тоже не открывается: виноват способ, профили перебираются.
func TestYouTubeMediaFailureOnAllNodesStillScansProfiles(t *testing.T) {
	a, _ := recoveryFixture(t)
	a.measure = func(context.Context, string, bool) []youtubeCheck { return mediaOnlyFailed() }
	a.altMedia = func(context.Context, bool) youtubeCheck { return youtubeCheck{Target: "media_transport", Stage: "tls"} }
	a.round(t.Context())
	a.round(t.Context())
	if a.lastScan.IsZero() {
		t.Fatal("сбой на всех узлах не запустил перебор профилей")
	}
	if host, observed := a.p.mediaHost(); !observed || host == "" {
		t.Fatal("узел снят с проверок без причины")
	}
}

// Пока плеер стучится в сломанный узел, YouTube не возвращается на прямой путь.
func TestYouTubeFallbackStaysWhilePlayerUsesDeadNode(t *testing.T) {
	a, _ := recoveryFixture(t)
	a.route = func(bool) {}
	a.setFallback(true)
	dead := a.p.media
	a.p.markDeadMedia(dead, time.Now())
	a.checkedShape = [2]bool{true, true}
	a.measure = func(context.Context, string, bool) []youtubeCheck { return goodYouTubeChecks(true) }
	for range 4 {
		a.p.mu.Lock()
		a.p.deadMedia[dead].seen = time.Now()
		a.p.mu.Unlock()
		a.round(t.Context())
	}
	if !a.fallback {
		t.Fatal("YouTube вернулся на прямой путь, хотя плеер сидит на сломанном узле")
	}
	a.p.mu.Lock()
	a.p.deadMedia[dead].seen = time.Now().Add(-2 * youtubeDeadNodeInUse)
	a.p.mu.Unlock()
	for range 3 {
		a.round(t.Context())
	}
	if a.fallback {
		t.Fatal("плеер ушёл со сломанного узла, а YouTube остался в WARP")
	}
}

func TestYouTubeVerifiedDirectKeepsFailingReserveWhilePlayerUsesDeadNode(t *testing.T) {
	a, _ := recoveryFixture(t)
	dead := a.p.media
	a.p.markDeadMedia(dead, time.Now())
	const other = "rr2---example.googlevideo.com"
	a.p.NoteTunneledMedia(other)
	a.p.NoteTunneledMedia(dead)
	a.media = other
	b := newYouTubeBypass(a.p, nil, nil, nil)
	b.bindRecovery(a, quietLog)
	a.setFallback(true)
	a.tunnelMeasure = func(_ context.Context, media string, _ bool) []youtubeCheck {
		if media != other {
			t.Errorf("reserve probed %q, want %q", media, other)
		}
		return mediaOnlyFailed()
	}
	a.measure = func(_ context.Context, name string, _ bool) []youtubeCheck {
		if media, _ := a.p.mediaHost(); media != other {
			t.Errorf("direct probe used %q, want %q", media, other)
		}
		return goodYouTubeChecks(name == "split-forward")
	}

	a.round(t.Context())
	a.round(t.Context())
	if a.p.current() != "split-forward" {
		t.Fatalf("direct profile was not verified: profile=%q", a.p.current())
	}
	if !b.Router.UsingTunnel() || !a.fallback {
		t.Fatal("verified profile dropped the reserve without checking the paused CDN still in use")
	}
}
