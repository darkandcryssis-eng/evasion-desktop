package main

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fitting-1c/evasion/internal/warp"
)

func testWARPAccount(t *testing.T, id string) *warp.Account {
	t.Helper()
	kp, err := warp.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	return &warp.Account{
		Keypair:       *kp,
		DeviceID:      id,
		Token:         "tok-" + id,
		IPv4:          netip.MustParseAddr("172.16.0.2"),
		IPv6:          netip.MustParseAddr("2606:4700:110::1"),
		PeerPublicKey: base64.StdEncoding.EncodeToString(make([]byte, 32)),
		PeerEndpoint:  "162.159.192.1:2408",
	}
}

func stubWARPRegister(t *testing.T, fn func(context.Context, *http.Client) (*warp.Account, error)) {
	t.Helper()
	prev := warpRegister
	warpRegister = fn
	t.Cleanup(func() { warpRegister = prev })
}

func putPoolAccount(t *testing.T, dir, name string, acc *warp.Account) {
	t.Helper()
	if err := saveWARPAccount(filepath.Join(dir, warpPoolDir, name), acc); err != nil {
		t.Fatal(err)
	}
}

func writeImport(t *testing.T, dir string) *warp.Keypair {
	t.Helper()
	kp, err := warp.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	text := "[Interface]\nPrivateKey = " + kp.Private + "\nAddress = 172.16.0.2/32, 2606:4700:110::2/128\n[Peer]\nPublicKey = " +
		base64.StdEncoding.EncodeToString(make([]byte, 32)) + "\nEndpoint = 162.159.193.1:500\n"
	if err := os.WriteFile(filepath.Join(dir, warpImportFile), []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	return kp
}

var quietLog = slog.New(slog.DiscardHandler)

func TestTakeWARPPoolAccountOldestFirstAndDropsBroken(t *testing.T) {
	dir := t.TempDir()
	if _, ok := takeWARPPoolAccount(dir); ok {
		t.Fatal("из пустого запаса что-то взято")
	}
	putPoolAccount(t, dir, "2.json", testWARPAccount(t, "second"))
	putPoolAccount(t, dir, "3.json", testWARPAccount(t, "third"))
	if err := os.WriteFile(filepath.Join(dir, warpPoolDir, "1.json"), []byte("{broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, warpPoolDir, "notes.txt"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	acc, ok := takeWARPPoolAccount(dir)
	if !ok || acc.DeviceID != "second" {
		t.Fatalf("взято %+v, ok=%v; ждали самое старое исправное", acc, ok)
	}
	if got := warpPoolFiles(dir); len(got) != 1 || filepath.Base(got[0]) != "3.json" {
		t.Fatalf("в запасе осталось %v", got)
	}
}

func TestWARPAccountForPrefersPoolOverRegistration(t *testing.T) {
	dir := t.TempDir()
	putPoolAccount(t, dir, "1.json", testWARPAccount(t, "spare"))
	stubWARPRegister(t, func(context.Context, *http.Client) (*warp.Account, error) {
		t.Fatal("регистрация при непустом запасе")
		return nil, nil
	})
	path := filepath.Join(dir, metaWARPStateFile)
	acc, err := warpAccountFor(context.Background(), path, metaWARPStateFile, quietLog)
	if err != nil || acc.DeviceID != "spare" {
		t.Fatalf("acc=%+v err=%v", acc, err)
	}
	saved, err := loadWARPAccount(path)
	if err != nil || saved.DeviceID != "spare" {
		t.Fatalf("устройство из запаса не сохранено: %+v %v", saved, err)
	}
	if len(warpPoolFiles(dir)) != 0 {
		t.Fatal("взятое устройство осталось в запасе")
	}
}

func TestWARPAccountForKeepsSavedAccount(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, metaWARPStateFile)
	if err := saveWARPAccount(path, testWARPAccount(t, "own")); err != nil {
		t.Fatal(err)
	}
	putPoolAccount(t, dir, "1.json", testWARPAccount(t, "spare"))
	acc, err := warpAccountFor(context.Background(), path, metaWARPStateFile, quietLog)
	if err != nil || acc.DeviceID != "own" || len(warpPoolFiles(dir)) != 1 {
		t.Fatalf("acc=%+v err=%v запас=%d", acc, err, len(warpPoolFiles(dir)))
	}
}

func TestWARPAccountForRegistersWhenPoolEmpty(t *testing.T) {
	dir := t.TempDir()
	var calls atomic.Int32
	stubWARPRegister(t, func(context.Context, *http.Client) (*warp.Account, error) {
		if calls.Add(1) < 3 {
			return nil, errors.New("timeout")
		}
		return testWARPAccount(t, "fresh"), nil
	})
	path := filepath.Join(dir, telegramCallWARPStateFile)
	acc, err := warpAccountFor(context.Background(), path, telegramCallWARPStateFile, quietLog)
	if err != nil || acc.DeviceID != "fresh" || calls.Load() != 3 {
		t.Fatalf("acc=%+v err=%v попыток=%d", acc, err, calls.Load())
	}
}

func TestWARPAccountForFallsBackToImportedFile(t *testing.T) {
	dir := t.TempDir()
	kp := writeImport(t, dir)
	stubWARPRegister(t, func(context.Context, *http.Client) (*warp.Account, error) {
		return nil, errors.New("registration closed")
	})
	path := filepath.Join(dir, discordVoiceWARPStateFile)
	acc, err := warpAccountFor(context.Background(), path, discordVoiceWARPStateFile, quietLog)
	if err != nil {
		t.Fatal(err)
	}
	if !acc.Imported || acc.Keypair.Public != kp.Public || acc.PeerEndpoint != "162.159.193.1:500" {
		t.Fatalf("взято не то устройство: %+v", acc)
	}
	if _, err := os.Stat(filepath.Join(dir, warpImportFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("файл владельца не помечен использованным")
	}
	if _, err := os.Stat(filepath.Join(dir, warpImportUsedFile)); err != nil {
		t.Fatal(err)
	}
	// Второй туннель файл владельца уже не получит.
	_, err = warpAccountFor(context.Background(), filepath.Join(dir, metaWARPStateFile), metaWARPStateFile, quietLog)
	if !errors.Is(err, errWARPRegister) {
		t.Fatalf("второй туннель: %v", err)
	}
}

func TestWARPAccountForReportsRegistrationWithoutImport(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, warpImportFile), []byte("[Interface]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	stubWARPRegister(t, func(context.Context, *http.Client) (*warp.Account, error) {
		return nil, errors.New("403")
	})
	_, err := warpAccountFor(context.Background(), filepath.Join(dir, metaWARPStateFile), metaWARPStateFile, quietLog)
	if !errors.Is(err, errWARPRegister) {
		t.Fatalf("err=%v", err)
	}
	if _, serr := os.Stat(filepath.Join(dir, warpImportFile)); serr != nil {
		t.Fatal("битый файл владельца помечен использованным")
	}
}

func TestFillWARPPoolStopsAtSizeAndOnError(t *testing.T) {
	dir := t.TempDir()
	n := 0
	added, err := fillWARPPool(context.Background(), dir, func(context.Context) (*warp.Account, error) {
		n++
		return testWARPAccount(t, "p"), nil
	})
	if err != nil || added != warpPoolSize || n != warpPoolSize || len(warpPoolFiles(dir)) != warpPoolSize {
		t.Fatalf("added=%d n=%d err=%v", added, n, err)
	}
	for _, p := range warpPoolFiles(dir) {
		if st, _ := os.Stat(p); st.Mode().Perm()&0077 != 0 && os.PathSeparator == '/' {
			t.Fatalf("файл запаса доступен другим: %v", st.Mode())
		}
	}
	added, err = fillWARPPool(context.Background(), dir, func(context.Context) (*warp.Account, error) {
		t.Fatal("регистрация при полном запасе")
		return nil, nil
	})
	if added != 0 || err != nil {
		t.Fatalf("added=%d err=%v", added, err)
	}

	empty := t.TempDir()
	boom := errors.New("429")
	added, err = fillWARPPool(context.Background(), empty, func(context.Context) (*warp.Account, error) { return nil, boom })
	if added != 0 || !errors.Is(err, boom) {
		t.Fatalf("added=%d err=%v", added, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := fillWARPPool(ctx, empty, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("отменённый контекст: %v", err)
	}
	blocked := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocked, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := fillWARPPool(context.Background(), blocked, func(context.Context) (*warp.Account, error) {
		return testWARPAccount(t, "p"), nil
	}); err == nil {
		t.Fatal("запись в недоступную папку не дала ошибки")
	}
}

func TestWARPPoolFillDueIsSingleFlightAndRateLimited(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	if !warpPoolFillDue(dir, now) {
		t.Fatal("первое пополнение не разрешено")
	}
	if warpPoolFillDue(dir, now.Add(warpPoolFillEvery+time.Second)) {
		t.Fatal("второе пополнение во время первого")
	}
	warpPoolFillDone(dir)
	if warpPoolFillDue(dir, now.Add(time.Hour)) {
		t.Fatal("пополнение раньше срока")
	}
	if !warpPoolFillDue(dir, now.Add(warpPoolFillEvery)) {
		t.Fatal("пополнение не разрешено после срока")
	}
	warpPoolFillDone(dir)
}

func TestStartWARPPoolFillRegistersThroughTunnelDialer(t *testing.T) {
	dir := t.TempDir()
	dialed := make(chan struct{}, 1)
	stubWARPRegister(t, func(ctx context.Context, c *http.Client) (*warp.Account, error) {
		tr := c.Transport.(*http.Transport)
		if _, err := tr.DialContext(ctx, "tcp", "api.cloudflareclient.com:443"); err == nil {
			t.Error("dial stub должен вернуть ошибку")
		}
		return testWARPAccount(t, "bg"), nil
	})
	dial := func(context.Context, string, string) (net.Conn, error) {
		select {
		case dialed <- struct{}{}:
		default:
		}
		return nil, errors.New("stub")
	}
	startWARPPoolFill(dir, dial, quietLog)
	startWARPPoolFill(dir, dial, quietLog) // второй вызов не запускает пополнение
	deadline := time.Now().Add(5 * time.Second)
	for len(warpPoolFiles(dir)) < warpPoolSize {
		if time.Now().After(deadline) {
			t.Fatalf("запас не пополнен: %d", len(warpPoolFiles(dir)))
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case <-dialed:
	default:
		t.Fatal("регистрация шла не через туннель")
	}
	for {
		warpPoolMu.Lock()
		busy := warpPoolFilling[dir]
		warpPoolMu.Unlock()
		if !busy {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestNewWARPPoolPathNeverReusesName(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, warpPoolDir), 0o755); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for range 20 {
		p := newWARPPoolPath(dir, "team-")
		if seen[p] {
			t.Fatalf("имя %s выдано дважды", p)
		}
		seen[p] = true
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
