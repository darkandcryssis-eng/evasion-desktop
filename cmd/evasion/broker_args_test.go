//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCheckBrokerArgsAllowsShellCommands(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "runtime", "config.json")
	for _, args := range [][]string{
		{"run", "--mode", "intercept", "--config", cfg, "--quic", "off", "--voice", "ttl", "--json", "--stop-on-stdin-eof",
			"--youtube-profile", "split-sld", "--discord-tunnel-profile", filepath.Join(dir, "route.bin"), "--ip-list", filepath.Join(dir, "ips.txt"), "--observe"},
		{"run", "--game-only", "--json", "--stop-on-stdin-eof", "--game-adaptive=false", "--game-mode", "auto", "--game-exe", "/Applications/Albion Online.app"},
		{"run", "--listen", "127.0.0.1:1081", "--state-dir", "state"},
		{"doctor", "--json", "--config", cfg},
		{"cleanup", "--json"},
		{"youtube-tune", "--config", cfg},
		{"youtube-profile", "--config", cfg, "--profile", "current", "--quic", "off"},
		{"youtube-probe", "--target", "site", "--protocol", "tcp"},
	} {
		if err := checkBrokerArgs(args, dir); err != nil {
			t.Errorf("%v: %v", args, err)
		}
	}
}

func TestCheckBrokerArgsRejects(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "escape")); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"run", "--state-dir", "/etc"},
		{"run", "--state-dir", "../state"},
		{"run", "--state-dir=" + outside},
		{"run", "--state-dir", "escape/state"},
		{"run", "--config", "/etc/sudoers"},
		{"run", "--listen", "0.0.0.0:1080"},
		{"run", "--listen=192.168.0.10:1080"},
		{"run", "--game-socks", "10.0.0.1:1080"},
		{"run", "--unknown"},
		{"run", "positional"},
		{"run", "--json=maybe"},
		{"run", "--state-dir"},
		{"doctor", "--listen", "127.0.0.1:1"},
		{"status"},
		{},
	} {
		if err := checkBrokerArgs(args, dir); err == nil {
			t.Errorf("%v: expected rejection", args)
		}
	}
}
