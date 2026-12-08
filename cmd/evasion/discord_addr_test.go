package main

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fitting-1c/evasion/internal/hosts"
)

type addrFixture struct {
	mu     sync.Mutex
	dialed []string
	p      *discordAddrPicker
}

func newAddrFixture(records map[string][]string, working map[string]bool, serving map[string]bool) *addrFixture {
	f := &addrFixture{}
	base := func(_ context.Context, _ string, addr string) (net.Conn, error) {
		f.mu.Lock()
		f.dialed = append(f.dialed, addr)
		f.mu.Unlock()
		return nil, errors.New("no network in test")
	}
	f.p = newDiscordAddrPicker(base, nil)
	f.p.lookup = func(_ context.Context, host string) ([]string, error) { return records[host], nil }
	f.p.probe = func(_ context.Context, ip string) (string, bool) { return "", working[ip] }
	f.p.serves = func(_ context.Context, ip, host string) bool { return serving[ip+"|"+host] }
	return f
}

func (f *addrFixture) dial(addr string) string {
	f.mu.Lock()
	f.dialed = nil
	f.mu.Unlock()
	_, _ = f.p.dial(context.Background(), "tcp", addr)
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dialed[0]
}

func TestDiscordAddrPrefersWorkingOwnAddress(t *testing.T) {
	f := newAddrFixture(
		map[string][]string{"discord.com": {"162.159.137.232", "162.159.128.233"}, "www.cloudflare.com": {"104.16.1.1"}},
		map[string]bool{"162.159.128.233": true, "104.16.1.1": true},
		map[string]bool{"162.159.128.233|discord.com": true, "162.159.128.233|gateway.discord.gg": true},
	)
	if !f.p.scan(context.Background()) {
		t.Fatal("working address not found")
	}
	if got := f.dial("discord.com:443"); got != "162.159.128.233:443" {
		t.Fatalf("discord.com dialed %s", got)
	}
	if got := f.dial("gateway.discord.gg:443"); got != "162.159.128.233:443" {
		t.Fatalf("gateway dialed %s", got)
	}
	// Адрес не отдаёт сертификат узла — узел идёт обычным путём.
	if got := f.dial("cdn.discordapp.com:443"); got != "cdn.discordapp.com:443" {
		t.Fatalf("unverified host dialed %s", got)
	}
	// Голос, пакеты обновления и посторонние порты не трогаются.
	for _, addr := range []string{"c-arn07.discord.media:443", "stable.dl2.discordapp.net:443", "discord.com:80", "example.com:443"} {
		if got := f.dial(addr); got != addr {
			t.Fatalf("%s dialed %s", addr, got)
		}
	}
}

func TestDiscordAddrFallsBackToPoolAndToDirect(t *testing.T) {
	f := newAddrFixture(
		map[string][]string{"discord.com": {"162.159.137.232"}, "www.cloudflare.com": {"104.16.1.1"}},
		map[string]bool{"104.16.1.1": true},
		map[string]bool{"104.16.1.1|discord.com": true},
	)
	if !f.p.scan(context.Background()) {
		t.Fatal("pool address not used")
	}
	if got := f.dial("discord.com:443"); got != "104.16.1.1:443" {
		t.Fatalf("dialed %s", got)
	}
	none := newAddrFixture(map[string][]string{"discord.com": {"162.159.137.232"}}, nil, nil)
	if none.p.scan(context.Background()) {
		t.Fatal("frozen address accepted")
	}
	if got := none.dial("discord.com:443"); got != "discord.com:443" {
		t.Fatalf("dialed %s", got)
	}
}

func TestDiscordAddrAdoptsFirstWorkingAddressPinsHostsAndRemembers(t *testing.T) {
	f := newAddrFixture(
		map[string][]string{"discord.com": {"162.159.136.232", "162.159.138.232"}},
		map[string]bool{"162.159.136.232": true},
		map[string]bool{"162.159.136.232|discord.com": true, "162.159.136.232|updates.discord.com": true},
	)
	var pinned []string
	picks := 0
	f.p.path = t.TempDir() + "/addr.json"
	f.p.pin = func(entries []hosts.Entry) error {
		pinned = nil
		for _, e := range entries {
			pinned = append(pinned, e.Host+"="+e.IP)
		}
		return nil
	}
	f.p.unpin = func() { pinned = nil }
	f.p.onPick = func() { picks++ }
	if !f.p.scan(context.Background()) {
		t.Fatal("working address not found")
	}
	if got := strings.Join(pinned, " "); got != "discord.com=162.159.136.232 updates.discord.com=162.159.136.232" {
		t.Fatalf("pinned %q", got)
	}
	if picks != 1 {
		t.Fatalf("stuck connections dropped %d times, want 1", picks)
	}

	// Следующий запуск берёт запомненный адрес до всякой проверки.
	next := newAddrFixture(nil, nil, map[string]bool{"162.159.136.232|discord.com": true})
	next.p.path = f.p.path
	next.p.restore()
	if got := next.dial("discord.com:443"); got != "162.159.136.232:443" {
		t.Fatalf("restored picker dialed %s", got)
	}
	// Проверка не нашла ни одного адреса — запомненный сбрасывается.
	if next.p.scan(context.Background()) {
		t.Fatal("scan passed without addresses")
	}
	if got := next.dial("discord.com:443"); got != "discord.com:443" {
		t.Fatalf("stale address kept: %s", got)
	}
}

func TestDiscordAddrCarriesVoiceSignallingWhenAddressServesIt(t *testing.T) {
	f := newAddrFixture(
		map[string][]string{"discord.com": {"162.159.136.232"}},
		map[string]bool{"162.159.136.232": true},
		map[string]bool{"162.159.136.232|c-arn06-0e912530.discord.media": true},
	)
	f.p.scan(context.Background())
	if got := f.dial("c-arn06-0e912530.discord.media:443"); got != "162.159.136.232:443" {
		t.Fatalf("voice signalling dialed %s", got)
	}
	if got := f.dial("c-arn06-0e912530.discord.media:2096"); got != "162.159.136.232:2096" {
		t.Fatalf("voice signalling on an alternate port dialed %s", got)
	}
}

// Пока первый итог подбора не известен, соединение клиента ждёт его, а не
// уходит на случайный адрес: на замороженном клиент виснет на проверке обновлений.
func TestDiscordAddrClientWaitsForFirstPick(t *testing.T) {
	old := discordAddrFirstWait
	discordAddrFirstWait = 5 * time.Second
	t.Cleanup(func() { discordAddrFirstWait = old })
	f := newAddrFixture(map[string][]string{"discord.com": {"162.159.128.233", "162.159.136.232"}},
		map[string]bool{"162.159.136.232": true}, map[string]bool{"162.159.136.232|discord.com": true})
	done := make(chan string, 1)
	go func() { done <- f.dial("discord.com:443") }()
	select {
	case got := <-done:
		t.Fatalf("соединение ушло до подбора на %s", got)
	case <-time.After(150 * time.Millisecond):
	}
	if !f.p.scan(context.Background()) {
		t.Fatal("подбор не нашёл рабочий адрес")
	}
	select {
	case got := <-done:
		if got != "162.159.136.232:443" {
			t.Fatalf("после подбора соединение ушло на %s", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("соединение не продолжилось после подбора")
	}
}

func TestDiscordAddrClientDoesNotWaitWithoutAnyWorkingAddress(t *testing.T) {
	f := newAddrFixture(map[string][]string{"discord.com": {"162.159.128.233"}}, nil, nil)
	f.p.scan(context.Background())
	started := time.Now()
	if got := f.dial("discord.com:443"); got != "discord.com:443" {
		t.Fatalf("без рабочих адресов соединение ушло на %s", got)
	}
	if time.Since(started) > time.Second {
		t.Fatal("соединение ждало после завершённой проверки")
	}
}
