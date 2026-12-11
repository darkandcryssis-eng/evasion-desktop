package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"
)

type stubMetaDialer struct{}

func (stubMetaDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("stub")
}
func (stubMetaDialer) Close() error { return nil }

type fakeTransparentRedirect struct {
	mu       sync.Mutex
	active   bool
	domains  []string
	observed map[netip.Addr]string
	closed   bool
}

func (f *fakeTransparentRedirect) SetDomains(domains []string) {
	f.mu.Lock()
	f.domains = append([]string(nil), domains...)
	f.mu.Unlock()
}

func (f *fakeTransparentRedirect) Observe(host string, ip netip.Addr, _ time.Duration) {
	f.mu.Lock()
	if f.observed == nil {
		f.observed = make(map[netip.Addr]string)
	}
	f.observed[ip] = host
	f.mu.Unlock()
}

func (f *fakeTransparentRedirect) Active() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.active && !f.closed
}

func (f *fakeTransparentRedirect) Close() {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
}

func (f *fakeTransparentRedirect) snapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.domains...)
}

func TestMetaReserveUsesTransparentRedirectWithoutTouchingPAC(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Pretend Windows ALREADY has a foreign proxy configured — PAC mode would be
	// blocked, whereas transparent WinDivert <-> gVisor redirect must work
	// without touching Windows AutoConfigURL at all!
	pac := &fakePAC{cur: internetSettings{AutoConfigURL: "http://corp.local/proxy.pac"}}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	r := newMetaReserve(ctx, t.TempDir(), []string{"instagram.com", "threads.net"}, nil, pac, "127.0.0.1:17659", logger)
	r.allowYouTube([]string{"youtube.com", "googlevideo.com"})
	r.open = func(context.Context) (metaDialer, error) { return stubMetaDialer{}, nil }

	tr := &fakeTransparentRedirect{active: true}
	r.setTransparent(tr)

	// Observe an IP from ClientHello -> must forward to redirector
	r.ObserveHostIP("www.youtube.com", netip.MustParseAddr("142.250.74.14"))
	tr.mu.Lock()
	gotHost := tr.observed[netip.MustParseAddr("142.250.74.14")]
	tr.mu.Unlock()
	if gotHost != "www.youtube.com" {
		t.Fatalf("observed=%q want www.youtube.com", gotHost)
	}

	// Activate YouTube reserve -> must publish to transparent redirector without touching PAC
	r.SetYouTube(true)
	waitMeta(t, r.YouTubePACActive)

	if cur, _ := pac.Snapshot(); cur.AutoConfigURL != "http://corp.local/proxy.pac" {
		t.Fatalf("Windows PAC was modified despite transparent redirect: %q", cur.AutoConfigURL)
	}
	gotDomains := tr.snapshot()
	if !slices.Contains(gotDomains, "youtube.com") || !slices.Contains(gotDomains, "googlevideo.com") {
		t.Fatalf("transparent domains missing YouTube: %v", gotDomains)
	}

	// Trigger Instagram reserve stalls -> must add Instagram domains without touching PAC
	for range metaStallLimit {
		r.Stall("www.instagram.com")
	}
	waitMeta(t, func() bool {
		return slices.Contains(tr.snapshot(), "instagram.com")
	})

	// Deactivate YouTube -> YouTube leaves transparent redirect, Instagram stays
	r.SetYouTube(false)
	waitMeta(t, func() bool {
		return !slices.Contains(tr.snapshot(), "youtube.com")
	})
	if r.YouTubePACActive() {
		t.Fatal("YouTubePACActive should be false after SetYouTube(false)")
	}
	if !slices.Contains(tr.snapshot(), "instagram.com") {
		t.Fatalf("Instagram should remain in transparent redirect: %v", tr.snapshot())
	}

	// Close -> clears transparent domains and closes redirector without touching foreign PAC
	r.Close()
	if len(tr.snapshot()) != 0 || !tr.closed {
		t.Fatalf("Close did not clean up redirector: domains=%v closed=%v", tr.snapshot(), tr.closed)
	}
	if cur, _ := pac.Snapshot(); cur.AutoConfigURL != "http://corp.local/proxy.pac" {
		t.Fatalf("Close touched foreign PAC: %q", cur.AutoConfigURL)
	}
}

func TestSeedCandidatesForDomains(t *testing.T) {
	got := seedCandidatesForDomains([]string{"youtube.com", "ytimg.com", "instagram.com"})
	for _, want := range []string{"youtube.com", "www.youtube.com", "i.ytimg.com", "instagram.com", "www.instagram.com"} {
		if !slices.Contains(got, want) {
			t.Errorf("missing seed candidate %q in %v", want, got)
		}
	}
}
