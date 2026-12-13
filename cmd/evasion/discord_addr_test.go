package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fitting-1c/evasion/internal/hosts"
	"github.com/fitting-1c/evasion/internal/netbind"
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

func TestDiscordAddrCandidateLookupsRunConcurrently(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newAddrFixture(nil, nil, nil)
		f.p.known = []string{"192.0.2.3"}
		f.p.lookup = func(_ context.Context, host string) ([]string, error) {
			time.Sleep(time.Second)
			switch host {
			case discordAddrOwnHosts[0]:
				return []string{"192.0.2.2", "192.0.2.1"}, nil
			case discordAddrOwnHosts[1]:
				return []string{"192.0.2.2"}, nil
			case discordAddrPoolHosts[0]:
				return []string{"192.0.2.4", "192.0.2.3"}, nil
			default:
				return nil, nil
			}
		}
		start := time.Now()
		own, pool := f.p.candidates(t.Context())
		if elapsed := time.Since(start); elapsed != time.Second {
			t.Fatalf("candidate lookups took %v, want one concurrent lookup interval", elapsed)
		}
		if !slices.Equal(own, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}) || !slices.Equal(pool, []string{"192.0.2.4"}) {
			t.Fatalf("candidate order: own %v, pool %v", own, pool)
		}
	})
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

func TestDiscordAddrSlowCandidatesLeaveTimeForGatewayFallback(t *testing.T) {
	for _, stage := range []string{"TLS", "TCP"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const target = "gateway.discord.gg:443"
				block := func(ctx context.Context) {
					ctx, cancel := context.WithTimeout(ctx, discordAddrVerify)
					defer cancel()
					<-ctx.Done()
				}
				p := newDiscordAddrPicker(func(ctx context.Context, _, addr string) (net.Conn, error) {
					if addr != target {
						if stage != "TCP" {
							t.Fatalf("dialed unverified address %s", addr)
						}
						block(ctx)
						return nil, context.DeadlineExceeded
					}
					deadline, ok := ctx.Deadline()
					if !ok || time.Until(deadline) < discordAddrFallbackReserve {
						t.Fatalf("no time left for gateway fallback: %v", time.Until(deadline))
					}
					conn, peer := net.Pipe()
					defer peer.Close()
					return conn, nil
				}, nil)
				p.good = []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}
				p.serves = func(ctx context.Context, _, _ string) bool {
					if stage == "TCP" {
						return true
					}
					block(ctx)
					return false
				}
				p.settle()
				start := time.Now()
				conn, err := p.dial(t.Context(), "tcp", target)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if elapsed := time.Since(start); elapsed >= discordAddrConnect {
					t.Fatalf("gateway fallback connected after %v", elapsed)
				}
			})
		})
	}
}

func TestDiscordAddrSkipsCandidateWithFailedGatewayExchange(t *testing.T) {
	const bad, good = "162.159.136.232", "162.159.138.232"
	var dialed []string
	base := func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		conn, peer := net.Pipe()
		peer.Close()
		return conn, nil
	}
	picker := newDiscordAddrPicker(base, nil)
	picker.good = []string{bad, good}
	picker.settle()
	target := net.JoinHostPort(discordGatewayHost, "443")
	picker.serves = discordAddrServes(base, func(ctx context.Context, probe netbind.DialContextFunc) error {
		conn, err := probe(ctx, "tcp4", target)
		if err != nil {
			return err
		}
		conn.Close()
		if dialed[len(dialed)-1] == bad+":443" {
			return errors.New("WebSocket: HTTP 403")
		}
		return nil
	})

	conn, err := picker.dial(t.Context(), "tcp", target)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	want := []string{bad + ":443", good + ":443", good + ":443"}
	if !slices.Equal(dialed, want) {
		t.Fatalf("dials = %v, want %v", dialed, want)
	}
}

func TestDiscordAddrShortHealthDeadlineLeavesTimeForDirectDial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
		defer cancel()
		const host = "discord.com:443"
		picker := newDiscordAddrPicker(func(ctx context.Context, _, address string) (net.Conn, error) {
			deadline, _ := ctx.Deadline()
			if address != host || time.Until(deadline) != discordAddrFallbackReserve {
				t.Fatalf("fallback to %s with %v left", address, time.Until(deadline))
			}
			conn, peer := net.Pipe()
			peer.Close()
			return conn, nil
		}, nil)
		conn, err := picker.dial(ctx, "tcp4", host)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	})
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

	// Следующий запуск берёт запомненный адрес, если проверка затянулась.
	old := discordAddrFirstWait
	discordAddrFirstWait = 20 * time.Millisecond
	t.Cleanup(func() { discordAddrFirstWait = old })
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

func TestDiscordAddrRestoredAddressDoesNotWaitForNewDNSCandidates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const saved = "8.6.112.0"
		const host = "discord.com"
		f := newAddrFixture(nil, map[string]bool{saved: true}, map[string]bool{saved + "|" + host: true})
		f.p.good, f.p.restored = []string{saved}, true
		f.p.base = func(_ context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp4" || addr != saved+":443" {
				t.Fatalf("dialed %s %s rather than the working restored address", network, addr)
			}
			conn, peer := net.Pipe()
			peer.Close()
			return conn, nil
		}
		dnsStarted := make(chan struct{})
		var once sync.Once
		f.p.lookup = func(ctx context.Context, _ string) ([]string, error) {
			once.Do(func() { close(dnsStarted) })
			<-ctx.Done()
			return nil, ctx.Err()
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			f.p.scan(ctx)
		}()
		<-dnsStarted
		start := time.Now()
		conn, err := f.p.dial(t.Context(), "tcp", host+":443")
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		if elapsed := time.Since(start); elapsed >= discordAddrFirstWait {
			t.Errorf("live dial waited %v for new DNS candidates", elapsed)
		}
		cancel()
		<-done
	})
}

func TestDiscordAddrPersistsNewCandidatesAfterEarlyRestore(t *testing.T) {
	path := t.TempDir() + "/addr.json"
	synctest.Test(t, func(t *testing.T) {
		const working, backup = "162.159.138.232", "162.159.136.232"
		const host = "discord.com"
		f := newAddrFixture(nil, map[string]bool{working: true}, map[string]bool{working + "|" + host: true})
		f.p.path = path
		initial, err := json.Marshal(discordAddrSaved{Addrs: []string{working}, At: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, initial, 0o644); err != nil {
			t.Fatal(err)
		}
		f.p.restore()
		pins := 0
		f.p.pin = func(_ []hosts.Entry) error { pins++; return nil }
		f.p.unpin = func() {}
		dnsReady := make(chan struct{})
		f.p.lookup = func(_ context.Context, name string) ([]string, error) {
			<-dnsReady
			if name == host {
				return []string{backup}, nil
			}
			return nil, nil
		}
		done := make(chan bool, 1)
		go func() { done <- f.p.scan(t.Context()) }()
		synctest.Wait()
		close(dnsReady)
		if !<-done {
			t.Fatal("scan lost the working address")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var saved discordAddrSaved
		if err := json.Unmarshal(data, &saved); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(saved.Addrs, []string{working}) || !slices.Equal(saved.Known, []string{backup}) {
			t.Fatalf("saved addresses = %v, known = %v", saved.Addrs, saved.Known)
		}
		if saved.Pinned[host] != working || pins != 1 {
			t.Fatalf("saved pins = %v, pin calls = %d", saved.Pinned, pins)
		}
	})
}

// Адрес прошлого запуска сегодня заморожен: клиент ждёт проверку и уходит на
// первый рабочий адрес, не дожидаясь таймаута замороженных.
func TestDiscordAddrStaleRestoredAddressIsReplacedBeforeClientConnects(t *testing.T) {
	old := discordAddrFirstWait
	discordAddrFirstWait = 5 * time.Second
	t.Cleanup(func() { discordAddrFirstWait = old })
	path := t.TempDir() + "/addr.json"
	stale := `{"addrs":["162.159.136.232"],"pinned":{"discord.com":"162.159.136.232"},"at":"` + time.Now().UTC().Format(time.RFC3339) + `"}`
	if err := os.WriteFile(path, []byte(stale), 0o644); err != nil {
		t.Fatal(err)
	}
	f := newAddrFixture(
		map[string][]string{"discord.com": {"162.159.136.232", "162.159.138.232"}, "www.cloudflare.com": {"8.6.112.0"}},
		map[string]bool{"8.6.112.0": true},
		map[string]bool{"8.6.112.0|discord.com": true, "162.159.136.232|discord.com": true},
	)
	release := make(chan struct{})
	f.p.probe = func(_ context.Context, ip string) (string, bool) {
		if ip == "8.6.112.0" {
			return "", true
		}
		<-release // замороженный адрес отвечает только по таймауту
		return "", false
	}
	var mu sync.Mutex
	var pinned string
	f.p.path = path
	f.p.pin = func(entries []hosts.Entry) error {
		mu.Lock()
		defer mu.Unlock()
		pinned = ""
		for _, e := range entries {
			pinned += e.Host + "=" + e.IP + " "
		}
		return nil
	}
	f.p.unpin = func() {}
	f.p.restore()
	done := make(chan string, 1)
	go func() { done <- f.dial("discord.com:443") }()
	select {
	case got := <-done:
		t.Fatalf("соединение ушло на непроверенный адрес %s", got)
	case <-time.After(100 * time.Millisecond):
	}
	scanned := make(chan bool, 1)
	go func() { scanned <- f.p.scan(context.Background()) }()
	select {
	case got := <-done:
		if got != "8.6.112.0:443" {
			t.Fatalf("соединение ушло на %s", got)
		}
	case <-time.After(discordAddrPoolGrace + 3*time.Second):
		t.Fatal("клиент ждал таймаута замороженных адресов")
	}
	mu.Lock()
	if pinned != "discord.com=8.6.112.0 " {
		t.Fatalf("в hosts закреплено %q", pinned)
	}
	mu.Unlock()
	close(release)
	if !<-scanned {
		t.Fatal("подбор не нашёл рабочий адрес")
	}
	var saved discordAddrSaved
	data, _ := os.ReadFile(path)
	if json.Unmarshal(data, &saved) != nil || strings.Join(saved.Addrs, ",") != "8.6.112.0" {
		t.Fatalf("запомнено %s", data)
	}
}

// Адрес прошлого запуска работает: он подтверждается первым, клиент не
// переводится на другой и соединения не обрываются.
func TestDiscordAddrRestoredAddressIsConfirmedFirst(t *testing.T) {
	path := t.TempDir() + "/addr.json"
	saved := `{"addrs":["162.159.138.232"],"at":"` + time.Now().Add(-time.Hour).UTC().Format(time.RFC3339) + `"}`
	if err := os.WriteFile(path, []byte(saved), 0o644); err != nil {
		t.Fatal(err)
	}
	f := newAddrFixture(
		map[string][]string{"discord.com": {"162.159.136.232", "162.159.138.232"}},
		map[string]bool{"162.159.136.232": true, "162.159.138.232": true},
		map[string]bool{"162.159.136.232|discord.com": true, "162.159.138.232|discord.com": true},
	)
	drops := 0
	f.p.path = path
	f.p.onPick = func() { drops++ }
	f.p.restore()
	if !f.p.scan(context.Background()) {
		t.Fatal("подбор не нашёл рабочий адрес")
	}
	if got := f.dial("discord.com:443"); got != "162.159.138.232:443" {
		t.Fatalf("соединение ушло на %s", got)
	}
	var now discordAddrSaved
	data, _ := os.ReadFile(path)
	if json.Unmarshal(data, &now) != nil || time.Since(now.At) > time.Minute {
		t.Fatalf("файл не переписан после подтверждения: %s", data)
	}
	if drops != 0 {
		t.Fatalf("соединения оборваны %d раз при работающем адресе", drops)
	}
}

func TestDiscordAddrConfirmChecksOnlyAddressesInUse(t *testing.T) {
	f := newAddrFixture(
		map[string][]string{"discord.com": {"162.159.128.233", "162.159.135.232", "162.159.137.232"}},
		map[string]bool{"162.159.128.233": true, "162.159.135.232": true},
		map[string]bool{"162.159.128.233|discord.com": true},
	)
	var mu sync.Mutex
	probed := map[string]int{}
	probe := f.p.probe
	f.p.probe = func(ctx context.Context, ip string) (string, bool) {
		mu.Lock()
		probed[ip]++
		mu.Unlock()
		return probe(ctx, ip)
	}
	if !f.p.scan(context.Background()) {
		t.Fatal("подбор не нашёл рабочий адрес")
	}
	mu.Lock()
	clear(probed)
	mu.Unlock()
	if !f.p.confirm(context.Background()) {
		t.Fatal("адреса в работе не подтверждены")
	}
	mu.Lock()
	defer mu.Unlock()
	if probed["162.159.137.232"] != 0 {
		t.Fatalf("подтверждение проверило замороженный адрес вне набора: %v", probed)
	}
	if probed["162.159.128.233"] != 1 || probed["162.159.135.232"] != 1 {
		t.Fatalf("адреса в работе не проверены: %v", probed)
	}
}

func TestDiscordAddrConfirmFailsWhenNoAddressInUsePasses(t *testing.T) {
	working := map[string]bool{"162.159.128.233": true}
	f := newAddrFixture(
		map[string][]string{"discord.com": {"162.159.128.233"}},
		working,
		map[string]bool{"162.159.128.233|discord.com": true},
	)
	if !f.p.scan(context.Background()) {
		t.Fatal("подбор не нашёл рабочий адрес")
	}
	working["162.159.128.233"] = false
	if f.p.confirm(context.Background()) {
		t.Fatal("подтверждение прошло без единого рабочего адреса: нужен полный перебор")
	}
}

func TestDiscordAddrDropsOnlyWhenAddressInUseIsLost(t *testing.T) {
	a, b := "162.159.128.233", "162.159.135.232"
	f := newAddrFixture(
		map[string][]string{"discord.com": {a, b}},
		map[string]bool{a: true, b: true},
		// Набор в тесте не дозванивается, поэтому сертификат подтверждает
		// только a: иначе dial отметил бы оба адреса как занятые.
		map[string]bool{a + "|discord.com": true},
	)
	drops := 0
	f.p.onPick = func() { drops++ }
	if !f.p.scan(context.Background()) {
		t.Fatal("подбор не нашёл рабочий адрес")
	}
	if got := f.dial("discord.com:443"); got != a+":443" {
		t.Fatalf("соединение ушло на %s", got)
	}
	drops = 0
	f.p.adopt(context.Background(), []string{a}, false)
	if drops != 0 {
		t.Fatalf("соединения оборваны, хотя их адрес остался рабочим")
	}
	f.p.adopt(context.Background(), []string{b}, false)
	if drops != 1 {
		t.Fatalf("соединения на выпавшем адресе не оборваны: %d", drops)
	}
}
