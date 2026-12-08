package gamefilter

import "testing"

func TestSystemOptionsAllowOnlyTheirOwnProtectedNames(t *testing.T) {
	image := `C:\Users\u\AppData\Local\Discord\app-1.0.9\Discord.exe`
	user := Options{Mode: "strong", Protocol: "udp", Executables: []string{image}}
	if user.Match(image) != "" || user.Validate() == nil {
		t.Fatal("a user-chosen set must not cover a protected client")
	}
	system := user
	system.System = true
	if system.Match(image) != "custom" {
		t.Fatal("a system set must cover the client it names")
	}
	if system.protected("discord.exe") || !system.protected("chrome.exe") {
		t.Fatal("a system set lifts protection only from its own names")
	}
	if system.Match(`C:\Program Files\Google\Chrome\Application\chrome.exe`) != "" {
		t.Fatal("a browser must stay outside a system set")
	}
}
