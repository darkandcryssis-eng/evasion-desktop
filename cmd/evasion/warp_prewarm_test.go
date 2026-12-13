package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/discordvoice"
	"github.com/fitting-1c/evasion/internal/warp"
)

func stubWARPRegisterTeam(t *testing.T, fn func(context.Context, *http.Client, string) (*warp.Account, error)) {
	t.Helper()
	prev := warpRegisterTeam
	warpRegisterTeam = fn
	t.Cleanup(func() { warpRegisterTeam = prev })
}

func writeTeamToken(t *testing.T, dir, token string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, warpTeamTokenFile), []byte(token), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestPrewarmWARPRegistersMissingDevices(t *testing.T) {
	dir := t.TempDir()
	if err := saveWARPAccount(filepath.Join(dir, metaWARPStateFile), testWARPAccount(t, "kept")); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	stubWARPRegister(t, func(context.Context, *http.Client) (*warp.Account, error) {
		calls.Add(1)
		return testWARPAccount(t, "new"), nil
	})
	var buf syncBuffer
	prewarmWARP(context.Background(), dir, []string{metaWARPStateFile, telegramCallWARPStateFile}, 0, slog.New(slog.NewTextHandler(&buf, nil)))
	if calls.Load() != 1 {
		t.Fatalf("registrations = %d, want 1", calls.Load())
	}
	if acc, err := loadWARPAccount(filepath.Join(dir, metaWARPStateFile)); err != nil || acc.DeviceID != "kept" {
		t.Fatalf("meta device replaced: %v %v", acc, err)
	}
	if acc, err := loadWARPAccount(filepath.Join(dir, telegramCallWARPStateFile)); err != nil || acc.DeviceID != "new" {
		t.Fatalf("telegram device: %v %v", acc, err)
	}
	if !strings.Contains(buf.String(), "готово=2") {
		t.Fatalf("summary missing: %q", buf.String())
	}
}

func TestPrewarmWARPReportsFailureAndContinues(t *testing.T) {
	dir := t.TempDir()
	stubWARPRegister(t, func(context.Context, *http.Client) (*warp.Account, error) {
		return nil, errors.New("blocked")
	})
	var buf syncBuffer
	prewarmWARP(context.Background(), dir, []string{telegramCallWARPStateFile}, 0, slog.New(slog.NewTextHandler(&buf, nil)))
	out := buf.String()
	if !strings.Contains(out, "заготовка WARP не удалась") || !strings.Contains(out, "готово=0") {
		t.Fatalf("log: %q", out)
	}
}

func TestPrewarmWARPNothingOrCancelled(t *testing.T) {
	stubWARPRegister(t, func(context.Context, *http.Client) (*warp.Account, error) {
		t.Fatal("registered")
		return nil, nil
	})
	prewarmWARP(context.Background(), t.TempDir(), nil, 0, quietLog)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	prewarmWARP(ctx, t.TempDir(), []string{metaWARPStateFile}, time.Hour, quietLog)
}

func TestPrewarmWARPStopsWhenCancelledDuringRegistration(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	stubWARPRegister(t, func(context.Context, *http.Client) (*warp.Account, error) {
		cancel()
		return nil, context.Canceled
	})
	var buf syncBuffer
	prewarmWARP(ctx, t.TempDir(), []string{metaWARPStateFile}, 0, slog.New(slog.NewTextHandler(&buf, nil)))
	if strings.Contains(buf.String(), "готово=") {
		t.Fatalf("summary after cancel: %q", buf.String())
	}
}

func TestConsumeWARPTeamTokenFillsPoolAndMarksUsed(t *testing.T) {
	dir := t.TempDir()
	writeTeamToken(t, dir, "jwt-1")
	var n atomic.Int32
	stubWARPRegisterTeam(t, func(_ context.Context, _ *http.Client, token string) (*warp.Account, error) {
		if token != "jwt-1" {
			t.Errorf("token %q", token)
		}
		return testWARPAccount(t, "team-"+string(rune('a'+n.Add(1)))), nil
	})
	if got := consumeWARPTeamToken(context.Background(), dir, quietLog); got != warpTeamDevices {
		t.Fatalf("added %d", got)
	}
	if len(warpPoolFiles(dir)) != warpTeamDevices {
		t.Fatalf("pool %v", warpPoolFiles(dir))
	}
	if _, err := os.Stat(filepath.Join(dir, warpTeamTokenFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("token still present: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, warpTeamTokenUsedFile)); err != nil {
		t.Fatal(err)
	}
	if acc, ok := takeWARPPoolAccount(dir); !ok || !strings.HasPrefix(acc.DeviceID, "team-") {
		t.Fatalf("pool account %v %v", acc, ok)
	}
}

func TestConsumeWARPTeamTokenKeepsTokenWhenNothingRegistered(t *testing.T) {
	dir := t.TempDir()
	writeTeamToken(t, dir, "expired")
	stubWARPRegisterTeam(t, func(context.Context, *http.Client, string) (*warp.Account, error) {
		return nil, errors.New("HTTP 403")
	})
	var buf syncBuffer
	if got := consumeWARPTeamToken(context.Background(), dir, slog.New(slog.NewTextHandler(&buf, nil))); got != 0 {
		t.Fatalf("added %d", got)
	}
	if _, err := os.Stat(filepath.Join(dir, warpTeamTokenFile)); err != nil {
		t.Fatalf("token removed: %v", err)
	}
	if !strings.Contains(buf.String(), "HTTP 403") {
		t.Fatalf("log: %q", buf.String())
	}
}

func TestConsumeWARPTeamTokenPartialStillMarksUsed(t *testing.T) {
	dir := t.TempDir()
	writeTeamToken(t, dir, "jwt")
	var n atomic.Int32
	stubWARPRegisterTeam(t, func(context.Context, *http.Client, string) (*warp.Account, error) {
		if n.Add(1) > 2 {
			return nil, errors.New("limit")
		}
		return testWARPAccount(t, "t"), nil
	})
	if got := consumeWARPTeamToken(context.Background(), dir, quietLog); got != 2 {
		t.Fatalf("added %d", got)
	}
	if _, err := os.Stat(filepath.Join(dir, warpTeamTokenUsedFile)); err != nil {
		t.Fatal(err)
	}
}

func TestConsumeWARPTeamTokenSkipsMissingHugeAndUnsavable(t *testing.T) {
	stubWARPRegisterTeam(t, func(context.Context, *http.Client, string) (*warp.Account, error) {
		return testWARPAccount(t, "t"), nil
	})
	if got := consumeWARPTeamToken(context.Background(), t.TempDir(), quietLog); got != 0 {
		t.Fatalf("missing token: %d", got)
	}

	dir := t.TempDir()
	writeTeamToken(t, dir, string(bytes.Repeat([]byte("x"), warpTeamTokenMax+1)))
	var buf syncBuffer
	if got := consumeWARPTeamToken(context.Background(), dir, slog.New(slog.NewTextHandler(&buf, nil))); got != 0 {
		t.Fatalf("huge token: %d", got)
	}
	if !strings.Contains(buf.String(), "слишком большой") {
		t.Fatalf("log: %q", buf.String())
	}

	dir = t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, warpTeamTokenFile), 0700); err != nil {
		t.Fatal(err)
	}
	buf = syncBuffer{}
	if got := consumeWARPTeamToken(context.Background(), dir, slog.New(slog.NewTextHandler(&buf, nil))); got != 0 {
		t.Fatalf("dir token: %d", got)
	}
	if !strings.Contains(buf.String(), "не прочитан") {
		t.Fatalf("log: %q", buf.String())
	}

	dir = t.TempDir()
	writeTeamToken(t, dir, "jwt")
	if err := os.WriteFile(filepath.Join(dir, warpPoolDir), nil, 0600); err != nil {
		t.Fatal(err)
	}
	buf = syncBuffer{}
	if got := consumeWARPTeamToken(context.Background(), dir, slog.New(slog.NewTextHandler(&buf, nil))); got != 0 {
		t.Fatalf("unsavable: %d", got)
	}
	if !strings.Contains(buf.String(), "не сохранено") {
		t.Fatalf("log: %q", buf.String())
	}
}

func TestWARPAccountForSerializesSamePath(t *testing.T) {
	dir := t.TempDir()
	var calls atomic.Int32
	stubWARPRegister(t, func(context.Context, *http.Client) (*warp.Account, error) {
		calls.Add(1)
		time.Sleep(20 * time.Millisecond)
		return testWARPAccount(t, "one"), nil
	})
	path := filepath.Join(dir, telegramCallWARPStateFile)
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := warpAccountFor(context.Background(), path, telegramCallWARPStateFile, quietLog); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("registrations = %d, want 1", calls.Load())
	}
}

func TestRunVoiceDesyncTelegramOnlyPassesDiscordUntouched(t *testing.T) {
	pkt := udpDiscoveryPacket(t)
	conn := &youtubeQUICConn{packets: []capture.Packet{pkt}}
	runVoiceDesync(context.Background(), conn, discordvoice.FoolTTL, voicePayloadNeutral, true, quietLog, nil)
	if len(conn.sent) != 1 || !bytes.Equal(conn.sent[0].Data, pkt.Data) {
		t.Fatalf("sent %d packets, want original only", len(conn.sent))
	}
}
