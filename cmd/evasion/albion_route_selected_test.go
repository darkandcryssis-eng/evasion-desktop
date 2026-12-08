package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAlbionSelected(t *testing.T) {
	if !albionSelected("") {
		t.Fatal("без списка маршрут работает как раньше")
	}
	file := filepath.Join(t.TempDir(), "game-filter.json")
	if albionSelected(file) {
		t.Fatal("нет файла — игра не выбрана")
	}
	write := func(body string) {
		if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"executables":["C:\\Games\\Other\\game.exe"]}`)
	if albionSelected(file) {
		t.Fatal("другая игра не включает маршрут Albion")
	}
	write(`{"mode":"strong","executables":["C:\\Games\\Other\\game.exe","D:\\Albion\\game\\albion-online.EXE"]}`)
	paths, ok := albionSelection(file)
	if !ok || len(paths) != 1 {
		t.Fatalf("Albion в списке, маршрут должен работать: %v %v", paths, ok)
	}
	got := albionChosen([]string{`C:\Temp\Albion-Online.exe`, `d:/albion/game/Albion-Online.exe`}, paths)
	if len(got) != 1 || got[0] != `d:/albion/game/Albion-Online.exe` {
		t.Fatalf("клиент узнаётся по полному пути: %v", got)
	}
	if got := albionChosen([]string{`C:\Temp\Albion-Online.exe`}, nil); len(got) != 1 {
		t.Fatalf("без списка подходит любой клиент: %v", got)
	}
	write(`{"mode":"off","executables":["D:\\Albion\\game\\Albion-Online.exe"]}`)
	if albionSelected(file) {
		t.Fatal("игровой фильтр выключен — маршрут Albion не работает")
	}
}
