//go:build windows

package gamefilter

import (
	"errors"
	"net"
	"os"
	"slices"
	"testing"
	"time"
)

func TestReadSocketTablesByProtocol(t *testing.T) {
	for _, tc := range []struct {
		mode, protocol string
		want           []string
	}{
		{"strong", "udp", []string{"udp4", "udp6"}},
		{"auto", "tcp", []string{"tcp4", "tcp6"}},
		{"balanced", "both", []string{"tcp4", "tcp6", "udp4", "udp6"}},
		{"off", "both", nil},
	} {
		var got []string
		rows, err := readSocketTables(Options{Mode: tc.mode, Protocol: tc.protocol}, func(protocol string, ipv6 bool) ([]socketRow, error) {
			family := "4"
			if ipv6 {
				family = "6"
			}
			got = append(got, protocol+family)
			return []socketRow{{protocol: protocol}}, nil
		})
		if err != nil || !slices.Equal(got, tc.want) || len(rows) != len(tc.want) {
			t.Fatalf("%s/%s: tables %v, rows %d, error %v", tc.mode, tc.protocol, got, len(rows), err)
		}
	}
}

func TestReadSocketTablesDropsPartialSnapshot(t *testing.T) {
	failed := errors.New("unavailable")
	rows, err := readSocketTables(Options{Mode: "strong", Protocol: "udp"}, func(protocol string, ipv6 bool) ([]socketRow, error) {
		if ipv6 {
			return nil, failed
		}
		return []socketRow{{protocol: protocol}}, nil
	})
	if !errors.Is(err, failed) || len(rows) != 0 {
		t.Fatalf("rows %v, error %v", rows, err)
	}
}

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
