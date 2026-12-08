package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// fakeAlbionTunnel открывает обычные сокеты на loopback; dead глотает исходящие.
type fakeAlbionTunnel struct {
	dead   bool
	closed bool
}

type blackhole struct{ net.PacketConn }

func (blackhole) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }

func (f *fakeAlbionTunnel) ListenUDP(bool) (net.PacketConn, error) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil || !f.dead {
		return pc, err
	}
	return blackhole{pc}, nil
}
func (f *fakeAlbionTunnel) ProbeUDP(context.Context) error { return nil }
func (f *fakeAlbionTunnel) Endpoint() string               { return "" }
func (f *fakeAlbionTunnel) Close() error                   { f.closed = true; return nil }

func albionEcho(t *testing.T) net.Addr {
	t.Helper()
	srv, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := srv.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = srv.WriteTo(buf[:n], from)
		}
	}()
	return srv.LocalAddr()
}

func albionRead(t *testing.T, c net.PacketConn, wait time.Duration) (string, error) {
	t.Helper()
	buf := make([]byte, 2048)
	_ = c.SetReadDeadline(time.Now().Add(wait))
	n, _, err := c.ReadFrom(buf)
	return string(buf[:n]), err
}

func TestAlbionLinkReplaysUnansweredPacketsOnNewTunnel(t *testing.T) {
	server := albionEcho(t)
	dead := &fakeAlbionTunnel{dead: true}
	link := newAlbionLink(dead)
	defer link.close()
	c, err := link.ListenUDP(false)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"one", "two"} {
		if _, err := c.WriteTo([]byte(m), server); err != nil {
			t.Fatalf("запись в мёртвый туннель должна буферизоваться: %v", err)
		}
	}
	if _, err := albionRead(t, c, 100*time.Millisecond); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("мёртвый туннель ответил: %v", err)
	}
	if !link.stalled(0) {
		t.Fatal("поток без ответов не считается зависшим")
	}

	if n := link.swap(&fakeAlbionTunnel{}); n != 2 {
		t.Fatalf("повторено %d пакетов, нужно 2", n)
	}
	if !dead.closed {
		t.Fatal("прежний туннель не закрыт")
	}
	for _, want := range []string{"one", "two"} {
		got, err := albionRead(t, c, 2*time.Second)
		if err != nil || got != want {
			t.Fatalf("после смены туннеля: %q, %v; нужно %q", got, err, want)
		}
	}
	if link.stalled(0) {
		t.Fatal("после ответов поток всё ещё считается зависшим")
	}
	// Отвеченные пакеты второй раз не повторяются, а свежие ответ сервера из
	// буфера не убирает: он пришёл на более ранний пакет.
	ac := c.(*albionConn)
	ac.mu.Lock()
	if len(ac.pending) != 2 {
		t.Fatalf("ответ убрал из буфера свежие пакеты: осталось %d", len(ac.pending))
	}
	ac.pending = albionFresh(ac.pending, time.Now())
	ac.mu.Unlock()
	if n := link.swap(&fakeAlbionTunnel{}); n != 0 {
		t.Fatalf("повторено %d отвеченных пакетов", n)
	}
	if _, err := c.WriteTo([]byte("three"), server); err != nil {
		t.Fatal(err)
	}
	if got, err := albionRead(t, c, 2*time.Second); err != nil || got != "three" {
		t.Fatalf("поток не работает после второй смены: %q, %v", got, err)
	}
}

func TestAlbionLinkDropsStalePacketsAndClosedConns(t *testing.T) {
	server := albionEcho(t)
	link := newAlbionLink(&fakeAlbionTunnel{dead: true})
	defer link.close()
	c, _ := link.ListenUDP(false)
	_, _ = c.WriteTo([]byte("old"), server)
	ac := c.(*albionConn)
	ac.mu.Lock()
	ac.pending[0].at = time.Now().Add(-2 * albionReplayWindow)
	ac.mu.Unlock()
	if n := link.swap(&fakeAlbionTunnel{}); n != 0 {
		t.Fatalf("повторён устаревший пакет: %d", n)
	}
	_ = c.Close()
	if _, err := c.WriteTo([]byte("x"), server); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("запись в закрытый поток: %v", err)
	}
	if _, err := albionRead(t, c, time.Second); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("чтение из закрытого потока: %v", err)
	}
	if n := link.swap(&fakeAlbionTunnel{}); n != 0 || len(link.conns) != 0 {
		t.Fatalf("закрытый поток остался в канале: %d, %d", n, len(link.conns))
	}
}

func TestAlbionWARPProfilesStartFromSaved(t *testing.T) {
	dir := t.TempDir()
	if got := albionWARPProfiles(dir); obfuscationLabel(got[0]) != "нет" {
		t.Fatalf("без сохранённого профиля первым идёт %q", obfuscationLabel(got[0]))
	}
	all := len(albionWARPProfiles(dir))
	if err := os.WriteFile(filepath.Join(dir, albionWARPProfileFile), []byte("quic-ya\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := albionWARPProfiles(dir)
	if obfuscationLabel(got[0]) != "quic-ya" || len(got) != all {
		t.Fatalf("первым идёт %q, всего %d из %d", obfuscationLabel(got[0]), len(got), all)
	}
	seen := map[string]bool{}
	for _, p := range got {
		seen[obfuscationLabel(p)] = true
	}
	if len(seen) != all {
		t.Fatalf("профили повторяются: %v", seen)
	}
}

// Молчание сервера считается по пакетам клиента и снимается ответом сервера.
func TestAlbionLinkCountsServerSilence(t *testing.T) {
	server := albionEcho(t)
	link := newAlbionLink(&fakeAlbionTunnel{dead: true})
	defer link.close()
	if d, n := link.silence(); d != 0 || n != 0 {
		t.Fatalf("без пакетов клиента молчания нет: %v %d", d, n)
	}
	c, err := link.ListenUDP(false)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		_, _ = c.WriteTo([]byte("x"), server)
	}
	time.Sleep(20 * time.Millisecond)
	if d, n := link.silence(); d <= 0 || n != 3 {
		t.Fatalf("ожидалось молчание на 3 пакета: %v %d", d, n)
	}
	link.swap(&fakeAlbionTunnel{})
	if _, err := albionRead(t, c, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	if d, n := link.silence(); d != 0 || n != 0 {
		t.Fatalf("ответ сервера должен снять молчание: %v %d", d, n)
	}
}
