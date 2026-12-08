package netcheck

import (
	"fmt"
	"strings"
	"testing"
)

func TestForeignProxyIsNamedInRouteFailure(t *testing.T) {
	code, text, hint := Failure("route", fmt.Errorf("browser: %w", errForeignProxy))
	if code != "route_foreign_proxy" || !strings.Contains(text, "чужой прокси") || !strings.Contains(hint, "Прокси-сервер") {
		t.Fatalf("код %q, текст %q, совет %q", code, text, hint)
	}
}
