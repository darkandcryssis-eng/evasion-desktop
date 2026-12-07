package discordproxy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteStatsFile(t *testing.T) {
	s := &Server{StatsFile: filepath.Join(t.TempDir(), "state", "discord-proxy.json")}
	s.track("gateway.discord.gg", func(st *hostStats) { st.opened, st.unreplied, st.silent = 3, 2, 2 })
	s.track("discord.com", func(st *hostStats) { st.opened, st.active = 1, 1 })
	s.writeStats()
	data, err := os.ReadFile(s.StatsFile)
	if err != nil {
		t.Fatal(err)
	}
	var snap StatsSnapshot
	if err := json.Unmarshal(data, &snap); err != nil || snap.At.IsZero() || len(snap.Hosts) != 2 ||
		snap.Hosts[0] != (HostStats{Host: "discord.com", Connections: 1, Active: 1}) ||
		snap.Hosts[1] != (HostStats{Host: "gateway.discord.gg", Connections: 3, Unreplied: 2, Silent: 2}) {
		t.Fatalf("snapshot %s: %+v %v", data, snap, err)
	}
}
