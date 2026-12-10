package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func evolveFixture(t *testing.T) (*youtubeRecovery, string) {
	t.Helper()
	a, _ := recoveryFixture(t)
	dir := t.TempDir()
	a.evo = newYouTubeEvolver(dir)
	if a.evo == nil {
		t.Fatal("генератор не создан")
	}
	a.evoKey = func() string { return "net" }
	a.evo.restore("net", a.p)
	return a, dir
}

func activeName(a *youtubeRecovery, name string) string {
	if name == "active" {
		a.p.mu.Lock()
		defer a.p.mu.Unlock()
		return a.p.active
	}
	return name
}

// Готовые профили не прошли — выводится потомок, проходит проверки, ставится
// действующим и вспоминается в той же сети после перезапуска.
func TestYouTubeEvolvesWhenFixedProfilesFail(t *testing.T) {
	a, dir := evolveFixture(t)
	a.measure = func(_ context.Context, name string, _ bool) []youtubeCheck {
		return goodYouTubeChecks(strings.HasPrefix(activeName(a, name), "evo-"))
	}
	for i := 0; i < 4 && !strings.HasPrefix(a.p.current(), "evo-"); i++ {
		a.round(context.Background())
	}
	got := a.p.current()
	if !youtubeEvolvedPattern.MatchString(got) {
		t.Fatalf("действующий профиль %q, ожидался выведенный", got)
	}
	if a.state.Profile != got || a.state.Phase != "recovered" {
		t.Fatalf("состояние не обновлено: %+v", a.state)
	}
	if _, err := os.Stat(filepath.Join(dir, youtubeEvolveFile)); err != nil {
		t.Fatalf("выведенный профиль не сохранён: %v", err)
	}
	b, _ := evolveFixture(t)
	b.evo.path = filepath.Join(dir, youtubeEvolveFile)
	b.evo.restore("net", b.p)
	if len(b.evo.names) != 1 || b.evo.names[0] != got || !b.p.known(got) {
		t.Fatalf("после перезапуска выведенные профили %v, ожидался %s", b.evo.names, got)
	}
	if b.evo.net.Steps[youtubeEvolveSteps[0]]+b.evo.net.Steps[youtubeEvolveSteps[1]]+b.evo.net.Steps[youtubeEvolveSteps[2]] != 1 {
		t.Fatalf("удачный шаг не запомнен: %v", b.evo.net.Steps)
	}
	b.evo.restore("other", b.p)
	if len(b.evo.names) != 0 || b.p.known(got) {
		t.Fatal("выведенный профиль другой сети остался доступен")
	}
}

// Все профили срываются ещё до TLS — это блокировка адреса, выводить
// потомков бессмысленно.
func TestYouTubeDoesNotEvolveWhenAddressIsBlocked(t *testing.T) {
	a, _ := evolveFixture(t)
	var mu sync.Mutex
	evolved := 0
	a.measure = func(_ context.Context, name string, _ bool) []youtubeCheck {
		if strings.HasPrefix(activeName(a, name), "evo-") {
			mu.Lock()
			evolved++
			mu.Unlock()
		}
		return []youtubeCheck{{Target: "site", Stage: "tcp"}, {Target: "image", Stage: "tcp"}, {Target: "media_transport", Stage: "tcp"}}
	}
	for i := 0; i < 3; i++ {
		a.round(context.Background())
	}
	if evolved != 0 {
		t.Fatalf("при блокировке адреса проверено %d потомков", evolved)
	}
}

// Не прошедший потомок больше не проверяется, выведение не чаще паузы.
func TestYouTubeEvolveRemembersFailuresAndPauses(t *testing.T) {
	a, _ := evolveFixture(t)
	tested := map[string]bool{}
	again := false
	second := false
	var mu sync.Mutex
	a.measure = func(_ context.Context, name string, _ bool) []youtubeCheck {
		mu.Lock()
		defer mu.Unlock()
		if n := activeName(a, name); strings.HasPrefix(n, "evo-") {
			if second && tested[n] {
				again = true
			}
			if !second {
				tested[n] = true
			}
		}
		return []youtubeCheck{{Target: "site", Stage: "tls"}, {Target: "image", Stage: "tls"}, {Target: "media_transport", Stage: "tls"}}
	}
	for i := 0; i < 3; i++ {
		a.round(context.Background())
	}
	if len(tested) == 0 || len(tested) > youtubeEvolveChildren {
		t.Fatalf("проверено потомков %d", len(tested))
	}
	if len(a.evo.net.Failed) != len(tested) {
		t.Fatalf("в чёрном списке %d из %d", len(a.evo.net.Failed), len(tested))
	}
	if a.evo.due("net") {
		t.Fatal("выведение снова разрешено сразу после круга")
	}
	if youtubeEvolvedPattern.MatchString(a.p.current()) {
		t.Fatal("не прошедший потомок остался действующим")
	}
	mu.Lock()
	second = true
	mu.Unlock()
	a.evo.lastRun = map[string]time.Time{}
	a.lastScan = time.Time{}
	a.round(context.Background())
	if again {
		t.Fatal("потомок из чёрного списка проверен снова")
	}
}
