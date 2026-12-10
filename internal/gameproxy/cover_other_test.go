//go:build !windows

package gameproxy

import (
	"context"
	"testing"
)

func TestBridgeIsWindowsOnly(t *testing.T) {
	b, err := Start(context.Background(), Options{})
	if b != nil || err == nil {
		t.Fatal("мост вне Windows")
	}
	var x Bridge
	(&x).Close()
	if x.Done() != nil || x.Err() == nil {
		t.Fatal("заглушка моста")
	}
}
