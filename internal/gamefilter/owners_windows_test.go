//go:build windows

package gamefilter

import (
	"net"
	"os"
	"testing"
	"time"
)

func TestNativeOwnershipUsesActualSocketPID(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	o := Default()
	o.Mode = "balanced"
	o.Executables = []string{self}
	owners := NewOwners(o)
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			address := "127.0.0.1:0"
			if network == "udp6" {
				address = "[::1]:0"
			}
			conn, err := net.ListenPacket(network, address)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			port := uint16(conn.LocalAddr().(*net.UDPAddr).Port)
			if !owners.OwnsCurrent("udp", port) {
				targets, reason := owners.Status()
				t.Fatalf("self socket not owned: %v %s", targets, reason)
			}
			if NewOwners(Default()).Owns("udp", port) {
				t.Fatal("unselected process was owned")
			}
		})
	}
}

// Устаревший снимок обновляется в фоне: Owns отвечает сразу по старому, а
// новый снимок приходит без участия пакетного пути.
func TestNativeOwnsRefreshesInBackground(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	o := Default()
	o.Mode = "balanced"
	o.Executables = []string{self}
	owners := NewOwners(o)
	if owners.Owns("udp", 1) {
		t.Fatal("unused port owned")
	}
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	port := uint16(conn.LocalAddr().(*net.UDPAddr).Port)
	owners.mu.Lock()
	owners.last = owners.last.Add(-time.Second)
	stale := owners.last
	owners.mu.Unlock()
	if owners.Owns("udp", port) {
		t.Fatal("stale snapshot answered with a fresh read")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		owners.mu.Lock()
		done := !owners.refreshing && owners.last.After(stale)
		owners.mu.Unlock()
		if done {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("background refresh did not finish")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !owners.Owns("udp", port) {
		t.Fatal("background refresh missed the new socket")
	}
}
