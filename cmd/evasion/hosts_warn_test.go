package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/fitting-1c/evasion/internal/config"
)

func TestTransportFallbackWarningNotRepeated(t *testing.T) {
	transportFallbackWarned.Store(nil)
	t.Cleanup(func() { transportFallbackWarned.Store(nil) })
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	a := []config.TransportFallbackEntry{{Domains: []string{"instagram.com"}}, {Domains: []string{"threads.com"}}}
	warnUnavailableTransportFallback(a, logger)
	warnUnavailableTransportFallback(a, logger)
	if n := strings.Count(buf.String(), "ни один кандидат"); n != 2 {
		t.Fatalf("same result must warn once per group, got %d lines:\n%s", n, buf.String())
	}
	warnUnavailableTransportFallback(a[:1], logger)
	if n := strings.Count(buf.String(), "ни один кандидат"); n != 3 {
		t.Fatalf("changed result must warn again, got %d lines", n)
	}
	warnUnavailableTransportFallback(nil, logger)
	warnUnavailableTransportFallback(a[:1], logger)
	if n := strings.Count(buf.String(), "ни один кандидат"); n != 4 {
		t.Fatalf("failure after recovery must warn again, got %d lines", n)
	}
}
