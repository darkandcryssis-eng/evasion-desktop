package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestEngineConnectivityMessage(t *testing.T) {
	var stdout bytes.Buffer
	if err := sendEngineMessage(&stdout, engineStarted, &interceptInfo{Filter: "tcp"}); err != nil {
		t.Fatal(err)
	}
	attempts := 0
	err := reportEngineConnectivity(t.Context(), &stdout, time.Second, time.Millisecond, func(context.Context) bool {
		attempts++
		return attempts > 1
	})
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if attempts != 2 || len(lines) != 2 || !strings.Contains(lines[0], `"version":1,"type":"interception_ready","info":`) ||
		lines[1] != `{"version":1,"type":"connectivity_ready"}` {
		t.Fatalf("IPC after %d probes: %s", attempts, &stdout)
	}
}

func TestEngineConnectivityDoesNotReportAfterCancellation(t *testing.T) {
	var stdout bytes.Buffer
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err := reportEngineConnectivity(ctx, &stdout, time.Second, time.Millisecond, func(context.Context) bool {
		cancel()
		return true
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("connectivity error = %v", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("IPC emitted after cancellation: %s", &stdout)
	}
}
