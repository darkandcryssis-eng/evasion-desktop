package tunnel_test

import (
	"testing"

	"github.com/fitting-1c/evasion/internal/tunnel"
	"github.com/fitting-1c/evasion/internal/tunnel/masquetest"
)

func TestLiveCountsOpenTunnels(t *testing.T) {
	srv := masquetest.StartWireGuard(t)
	before := tunnel.Live()
	tn, err := tunnel.Open(tunnel.Options{Account: srv.Account(t)})
	if err != nil {
		t.Fatal(err)
	}
	if got := tunnel.Live(); got != before+1 {
		t.Fatalf("after open: %d, want %d", got, before+1)
	}
	_ = tn.Close()
	_ = tn.Close()
	if got := tunnel.Live(); got != before {
		t.Fatalf("after double close: %d, want %d", got, before)
	}
}
