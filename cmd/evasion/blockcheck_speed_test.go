package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// TestProbeNRunsInParallel — пробы одного кандидата идут параллельно: пять
// проб по 200 мс укладываются примерно в одну пробу плюс разнос стартов, а не в
// пять подряд.
func TestProbeNRunsInParallel(t *testing.T) {
	var inFlight, peak, calls atomic.Int32
	m := &liveMeasurer{probeTimeout: time.Second, probe: func(ctx context.Context, _ string, _ time.Duration) bool {
		n := inFlight.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		defer inFlight.Add(-1)
		time.Sleep(2 * time.Second)
		return calls.Add(1)%2 == 1
	}}
	start := time.Now()
	got := m.probeN(context.Background(), "example.com", 5)
	took := time.Since(start)
	if got != 3 {
		t.Errorf("успешных проб %d, ожидалось 3", got)
	}
	if peak.Load() < 2 {
		t.Errorf("пробы шли последовательно (пик параллельности %d)", peak.Load())
	}
	if took > 2*time.Second+4*blockProbeGap+time.Second {
		t.Errorf("пять проб заняли %s, параллельность не работает", took)
	}
}

// TestProbeNStopsOnCancel — отменённый контекст не запускает новые пробы.
func TestProbeNStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var calls atomic.Int32
	m := &liveMeasurer{probe: func(context.Context, string, time.Duration) bool {
		calls.Add(1)
		return true
	}}
	if got := m.probeN(ctx, "example.com", 5); got > 1 {
		t.Errorf("после отмены засчитано %d проб", got)
	}
}

// TestMeasureHostsBaselineKeepsOrder — базовая линия по нескольким доменам
// меряется параллельно, но результат идёт в порядке доменов.
func TestMeasureHostsBaselineKeepsOrder(t *testing.T) {
	want := map[string]bool{"a.test": true, "b.test": false, "c.test": true, "d.test": false, "e.test": true}
	m := &liveMeasurer{probe: func(_ context.Context, h string, _ time.Duration) bool { return want[h] }}
	hosts := []string{"a.test", "b.test", "c.test", "d.test", "e.test"}
	got, err := m.MeasureHosts(context.Background(), nil, hosts, 2)
	if err != nil {
		t.Fatal(err)
	}
	for i, h := range hosts {
		exp := 0
		if want[h] {
			exp = 2
		}
		if got[i] != exp {
			t.Errorf("%s: %d, ожидалось %d", h, got[i], exp)
		}
	}
}

// TestRunBlockcheckSkipsOpenTarget — если голая цель открылась на всех пробах,
// кандидаты не меряются.
func TestRunBlockcheckSkipsOpenTarget(t *testing.T) {
	cands, err := starterCandidates()
	if err != nil {
		t.Fatal(err)
	}
	m := &fakeMeasurer{byID: map[string]struct {
		success, total int
		err            error
	}{"": {success: 3, total: 3}}}
	results := runBlockcheck(context.Background(), m, cands, "example.com", 3, discardLogger())
	if len(results) != 1 || results[0].Name != "base" {
		t.Fatalf("ожидалась только базовая линия, получено %d исходов", len(results))
	}
}

// TestPickCandidatesForBlockcheck — фильтр --strategies оставляет только
// названные кандидаты и отвергает неизвестные.
func TestPickCandidatesForBlockcheck(t *testing.T) {
	cands, err := starterCandidates()
	if err != nil {
		t.Fatal(err)
	}
	got, err := pickCandidates(cands, "hostfake-split, fake-twin-split-sni")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "hostfake-split" || got[1].Name != "fake-twin-split-sni" {
		t.Errorf("фильтр вернул %v", got)
	}
	if _, err := pickCandidates(cands, "nope"); err == nil {
		t.Error("неизвестная стратегия должна давать ошибку")
	}
}
