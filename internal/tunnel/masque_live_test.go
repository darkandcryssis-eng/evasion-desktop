package tunnel

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fitting-1c/evasion/internal/warp"
)

// TestMasqueLiveCloudflare — живая проверка на настоящем WARP. Запускается
// только с EVASION_LIVE_WARP=1: регистрирует устройство у Cloudflare.
func TestMasqueLiveCloudflare(t *testing.T) {
	if os.Getenv("EVASION_LIVE_WARP") != "1" {
		t.Skip("EVASION_LIVE_WARP не задан")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	acc, err := warp.Register(ctx, nil)
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	m, err := warp.EnrollMasque(ctx, nil, acc)
	if err != nil {
		t.Fatalf("EnrollMasque: %v", err)
	}
	tn, err := OpenMasque(ctx, MasqueOptions{Account: m})
	if err != nil {
		t.Fatalf("OpenMasque: %v", err)
	}
	defer tn.Close()
	info, err := tn.ExitInfo(ctx)
	if err != nil {
		t.Fatalf("ExitInfo: %v", err)
	}
	t.Logf("выход: %s (узел %s)", info, tn.Endpoint())
	if !strings.Contains(info, "warp=on") {
		t.Fatalf("трафик идёт не через WARP: %s", info)
	}
	if err := tn.ProbeUDP(ctx); err != nil {
		t.Fatalf("ProbeUDP: %v", err)
	}
}
