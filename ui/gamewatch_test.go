package main

import (
	"testing"
	"time"
)

func TestGamesRunningMatchByFullPath(t *testing.T) {
	s := GameFilterSettings{Executables: []string{`C:\Games\Warframe\Warframe.x64.exe`, `D:\Albion\Albion-Online.exe`}}
	got := gamesRunning(s, []string{"WARFRAME.X64.EXE", "steam.exe"}, []string{`c:\games\warframe\warframe.x64.exe`, `C:\Steam\steam.exe`})
	if len(got) != 1 || got[0] != s.Executables[0] {
		t.Fatalf("запущена только Warframe, получено %v", got)
	}
	if got = gamesRunning(s, []string{"Warframe.x64.exe"}, []string{`E:\Other\Warframe.x64.exe`}); len(got) != 0 {
		t.Fatalf("чужая программа с тем же именем не должна включать фильтр: %v", got)
	}
	if got = gamesRunning(s, []string{"Albion-Online.exe"}, nil); len(got) != 1 || got[0] != s.Executables[1] {
		t.Fatalf("игра с закрытым путём узнаётся по имени: %v", got)
	}
	if got = gamesRunning(GameFilterSettings{}, []string{"albion-online.exe"}, []string{`D:\Albion\Albion-Online.exe`}); len(got) != 0 {
		t.Fatal("без выбранных игр фильтр не нужен")
	}
}

func TestGameProcessMatcherSkipsUnrelatedPaths(t *testing.T) {
	match := gameProcessMatcher([]string{`D:\Games\Game.exe`, `E:/Other/Hidden.exe`})
	for name, want := range map[string]bool{
		"GAME.EXE": true, "game.exe": true, "hidden.exe": true,
		"other.exe": false, "game.exe.bak": false, "mygame.exe": false,
	} {
		if match(name) != want {
			t.Errorf("path lookup for %q: want %t", name, want)
		}
	}
}

func TestGameWatchStep(t *testing.T) {
	now := time.Unix(1000, 0)
	cases := []struct {
		name                     string
		armed, present, engineUp bool
		seenAgo                  time.Duration
		start, stop              bool
	}{
		{"не взведён", false, true, false, 0, false, false},
		{"игра появилась", true, true, false, 0, true, false},
		{"игра идёт", true, true, true, 0, false, false},
		{"только что вышли", true, false, true, 5 * time.Second, false, false},
		{"давно вышли", true, false, true, gameLinger, false, true},
		{"ждём игру", true, false, false, time.Hour, false, false},
	}
	for _, c := range cases {
		start, stop := gameWatchStep(now, c.armed, c.present, c.engineUp, now.Add(-c.seenAgo))
		if start != c.start || stop != c.stop {
			t.Errorf("%s: start=%v stop=%v", c.name, start, stop)
		}
	}
}
