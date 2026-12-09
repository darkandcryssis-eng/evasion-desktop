package main

import (
	"bytes"
	"context"
	"log/slog"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func healthField(fields []any, key string) (any, bool) {
	for i := 0; i+1 < len(fields); i += 2 {
		if fields[i] == key {
			return fields[i+1], true
		}
	}
	return nil, false
}

func TestHealthFieldsCPU(t *testing.T) {
	at := time.Unix(1000, 0)
	prev := healthSample{at: at, cpu: time.Second}
	cur := healthSample{at: at.Add(10 * time.Second), cpu: 3 * time.Second}
	mem := &runtime.MemStats{HeapAlloc: 5 << 20, Sys: 20 << 20, NumGC: 7}
	f := healthFields(prev, cur, mem, 42, 2, 4, 7, 1500*time.Microsecond)
	if v, _ := healthField(f, "процессор_%"); v != 5.0 {
		t.Fatalf("cpu = %v, want 5", v)
	}
	for key, want := range map[string]any{"память_мб": uint64(5), "от_системы_мб": uint64(20), "сборок_мусора": uint32(7), "потоков": 42, "туннелей_warp": 2, "чужих_пакетов": int64(7), "чужие_задержка_макс_мкс": int64(1500)} {
		if v, _ := healthField(f, key); v != want {
			t.Fatalf("%s = %v, want %v", key, v, want)
		}
	}
}

func TestHealthFieldsNoCPUWithoutBaseline(t *testing.T) {
	mem := &runtime.MemStats{}
	at := time.Unix(1000, 0)
	cases := []struct {
		name      string
		prev, cur healthSample
		cpus      int
	}{
		{"no previous sample", healthSample{}, healthSample{at: at, cpu: time.Second}, 4},
		{"clock went back", healthSample{at: at}, healthSample{at: at.Add(-time.Second)}, 4},
		{"cpu went back", healthSample{at: at, cpu: time.Second}, healthSample{at: at.Add(time.Second)}, 4},
		{"no cpus", healthSample{at: at}, healthSample{at: at.Add(time.Second)}, 0},
	}
	for _, tc := range cases {
		if _, ok := healthField(healthFields(tc.prev, tc.cur, mem, 1, 0, tc.cpus, 0, 0), "процессор_%"); ok {
			t.Fatalf("%s: cpu field present", tc.name)
		}
	}
}

func TestProcessCPUTimeGrows(t *testing.T) {
	start := processCPUTime()
	deadline := time.Now().Add(2 * time.Second)
	x := 0
	for processCPUTime() <= start && time.Now().Before(deadline) {
		for i := range 1_000_000 {
			x += i
		}
	}
	if processCPUTime() <= start {
		t.Fatalf("cpu time did not grow (%d)", x)
	}
}

func TestLogHealthWritesPeriodically(t *testing.T) {
	var buf syncBuffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); logHealth(ctx, logger, time.Millisecond, time.Millisecond) }()
	deadline := time.Now().Add(5 * time.Second)
	for strings.Count(buf.String(), "самочувствие движка") < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	out := buf.String()
	if strings.Count(out, "самочувствие движка") < 2 {
		t.Fatalf("want two health lines, got %q", out)
	}
	if !strings.Contains(out, "процессор_%") || !strings.Contains(out, "туннелей_warp=") {
		t.Fatalf("fields missing: %q", out)
	}
}
