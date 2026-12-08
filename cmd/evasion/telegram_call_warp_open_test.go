package main

import (
	"context"
	"errors"
	"slices"
	"testing"
)

type fakeWARPCandidate struct {
	endpoint string
	closed   bool
	onClose  func()
}

func (s *fakeWARPCandidate) Endpoint() string { return s.endpoint }

func (s *fakeWARPCandidate) Close() error {
	s.closed = true
	if s.onClose != nil {
		s.onClose()
	}
	return nil
}

func TestTelegramWARPPrefersOneSession(t *testing.T) {
	endpoints := []string{"192.0.2.1:2408", "192.0.2.2:500"}
	want := &fakeWARPCandidate{endpoint: endpoints[0]}
	calls := 0
	got, err := selectTelegramWARP(t.Context(), endpoints, 10, func(_ context.Context, selected []string, batch int) (*fakeWARPCandidate, error) {
		calls++
		if !slices.Equal(selected, endpoints[:1]) || batch != 1 {
			t.Fatalf("preferred route was not tested alone: %v, batch=%d", selected, batch)
		}
		return want, nil
	})
	if err != nil || got != want || calls != 1 || want.closed {
		t.Fatalf("single route should be used as is: got=%v err=%v calls=%d", got, err, calls)
	}
}

func TestTelegramWARPRetryDiscoversLateEndpoint(t *testing.T) {
	const saved = "162.159.195.1:2408"
	ordered := telegramWARPDiscoveryEndpoints(saved, nil, false)
	late, slow := ordered[len(ordered)-3], ordered[len(ordered)-1]
	exclude := map[string]struct{}{slow: {}}
	for _, retry := range []bool{false, true} {
		attempts := 0
		discovery := &fakeWARPCandidate{endpoint: late}
		fresh := &fakeWARPCandidate{endpoint: late}
		got, err := selectTelegramWARP(t.Context(), telegramWARPDiscoveryEndpoints(saved, exclude, retry), telegramCallWARPBatch,
			func(_ context.Context, selected []string, batch int) (*fakeWARPCandidate, error) {
				attempts++
				if attempts == 1 && !retry && selected[0] != saved {
					t.Fatalf("initial attempt did not start at the saved peer: %v", selected)
				}
				if attempts == 2 && selected[0] == slow {
					t.Fatal("retry promoted a recently failed peer")
				}
				limit := batch
				if !retry && attempts == 2 {
					limit *= 3
				}
				if slices.Contains(selected[:min(limit, len(selected))], late) {
					if !discovery.closed {
						return discovery, nil
					}
					return fresh, nil
				}
				return nil, context.DeadlineExceeded
			})
		if !retry && !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("first scan unexpectedly reached the late endpoint: %v", err)
		}
		if retry && (err != nil || got != fresh || !discovery.closed) {
			t.Fatalf("retry missed the reachable late endpoint: got %v, err %v", got, err)
		}
	}
}

func TestTelegramWARPReconnectsAfterDiscovery(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		endpoints := []string{"192.0.2.1:2408", "192.0.2.2:500", "192.0.2.3:1701"}
		discovery := &fakeWARPCandidate{endpoint: endpoints[1]}
		working := &fakeWARPCandidate{endpoint: endpoints[1]}
		if canceled {
			discovery.onClose = cancel
		}
		calls := 0
		got, err := selectTelegramWARP(ctx, endpoints, 10, func(_ context.Context, selected []string, batch int) (*fakeWARPCandidate, error) {
			calls++
			switch calls {
			case 1:
				if batch != 1 || !slices.Equal(selected, endpoints[:1]) {
					t.Fatalf("wrong initial candidate: %v/%d", selected, batch)
				}
				return nil, errors.New("preferred endpoint unavailable")
			case 2:
				want := []string{endpoints[1], endpoints[2], endpoints[0]}
				if batch != 10 || !slices.Equal(selected, want) {
					t.Fatalf("wrong discovery candidates: %v/%d", selected, batch)
				}
				return discovery, nil
			case 3:
				if !discovery.closed || batch != 1 || !slices.Equal(selected, endpoints[1:2]) {
					t.Fatalf("fresh session started before discovery was closed: %v/%d", selected, batch)
				}
				return working, nil
			default:
				t.Fatalf("unexpected extra call: %d", calls)
				return nil, nil
			}
		})
		cancel()
		if !discovery.closed {
			t.Fatal("discovery session leaked")
		}
		if canceled {
			if !errors.Is(err, context.Canceled) || got != nil || calls != 2 {
				t.Fatalf("opened a session after cancellation: got=%v err=%v calls=%d", got, err, calls)
			}
		} else if err != nil || got != working || calls != 3 || working.closed {
			t.Fatalf("unexpected final session: got=%v err=%v calls=%d", got, err, calls)
		}
	}
}
