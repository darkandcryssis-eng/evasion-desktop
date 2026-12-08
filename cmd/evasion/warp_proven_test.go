package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func planLabels(p *warpPlan) (labels, only []string) {
	for {
		obfs, endpoint, ok := p.next()
		if !ok {
			return labels, only
		}
		labels = append(labels, obfuscationLabel(obfs))
		only = append(only, endpoint)
	}
}

func TestWARPPlanWithoutProvenPairKeepsUsualOrder(t *testing.T) {
	labels, only := planLabels(newWARPPlan(t.TempDir(), "profile"))
	want := []string{"нет", "junk", "quic-ya", "dns-vk", "quic-vk-heavy"}
	if len(labels) != len(want) {
		t.Fatalf("порядок %v", labels)
	}
	for i := range want {
		if labels[i] != want[i] || only[i] != "" {
			t.Fatalf("порядок %v адреса %v", labels, only)
		}
	}
}

// Пара, с которой WARP поднялся у другого туннеля, пробуется первой и один раз.
func TestWARPPlanStartsWithProvenPair(t *testing.T) {
	dir := t.TempDir()
	saveWARPProven(dir, "quic-ya", "162.159.192.1:1701")
	labels, only := planLabels(newWARPPlan(dir, "profile"))
	// Следом тот же адрес без маскировки: сеть могла начать резать маскировку,
	// а не адрес, и короткая попытка дешевле перебора портов.
	if len(labels) != 7 || labels[0] != "quic-ya" || only[0] != "162.159.192.1:1701" ||
		labels[1] != "нет" || only[1] != "162.159.192.1:1701" || labels[2] != "нет" || only[2] != "" {
		t.Fatalf("порядок %v адреса %v", labels, only)
	}
}

// Проверенная пара без маскировки второй раз без маскировки не пробуется.
func TestWARPPlanPlainProvenPairIsTriedOnce(t *testing.T) {
	dir := t.TempDir()
	saveWARPProven(dir, "нет", "162.159.192.1:1701")
	labels, only := planLabels(newWARPPlan(dir, "profile"))
	if len(labels) != 6 || labels[0] != "нет" || only[0] != "162.159.192.1:1701" || only[1] != "" {
		t.Fatalf("порядок %v адреса %v", labels, only)
	}
}

// Пара появилась, пока туннель перебирал свои маскировки: следующая попытка — она.
func TestWARPPlanPicksUpPairProvenMeanwhile(t *testing.T) {
	dir := t.TempDir()
	p := newWARPPlan(dir, "profile")
	if obfs, only, _ := p.next(); obfuscationLabel(obfs) != "нет" || only != "" {
		t.Fatal("первая попытка не обычный перебор")
	}
	saveWARPProven(dir, "quic-ya", "162.159.192.1:1701")
	if obfs, only, _ := p.next(); obfuscationLabel(obfs) != "quic-ya" || only != "162.159.192.1:1701" {
		t.Fatalf("проверенная пара не взята: %s %s", obfuscationLabel(obfs), only)
	}
	if obfs, only, _ := p.next(); obfuscationLabel(obfs) != "нет" || only != "162.159.192.1:1701" {
		t.Fatalf("проверенный адрес не попробован без маскировки: %s %s", obfuscationLabel(obfs), only)
	}
	if obfs, only, _ := p.next(); obfuscationLabel(obfs) != "junk" || only != "" {
		t.Fatal("после проверенной пары перебор не продолжился")
	}
}

func TestWARPProvenRejectsForeignStaleAndBrokenRecords(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, warpProvenFile)
	stamp := time.Now().UTC().Format(time.RFC3339)
	for name, body := range map[string]string{
		"чужой адрес": `{"profile":"junk","endpoint":"10.0.0.1:2408","at":"` + stamp + `"}`,
		"имя узла":    `{"profile":"junk","endpoint":"example.com:2408","at":"` + stamp + `"}`,
		"устарел":     `{"profile":"junk","endpoint":"162.159.192.1:2408","at":"2020-01-01T00:00:00Z"}`,
		"не JSON":     `junk`,
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok := loadWARPProven(dir); ok {
			t.Errorf("%s: запись принята", name)
		}
	}
	saveWARPProven(dir, "junk", "188.114.97.1:500")
	if v, ok := loadWARPProven(dir); !ok || v.Profile != "junk" || v.Endpoint != "188.114.97.1:500" {
		t.Fatalf("годная запись не прочитана: %+v", v)
	}
}

// Проверенному адресу хватает времени на повтор рукопожатия WireGuard (5 с).
func TestWARPAttemptWaitCoversHandshakeRetry(t *testing.T) {
	if got := warpAttemptWait(warpPortWait, "162.159.192.1:1701"); got <= 5*time.Second {
		t.Fatalf("проверенный адрес ждёт %v", got)
	}
	if got := warpAttemptWait(warpPortWait, ""); got != warpPortWait {
		t.Fatalf("перебор портов ждёт %v", got)
	}
}
