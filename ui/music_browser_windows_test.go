//go:build windows

package main

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestDuplicateWindowsMusicShellTokenPreservesDesktopPrivileges(t *testing.T) {
	var source windows.Token
	err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY, &source)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()

	token, err := duplicateWindowsMusicShellToken(source)
	if err != nil {
		t.Fatalf("duplicate shell token (elevated=%t): %v", source.IsElevated(), err)
	}
	defer token.Close()
	if token.IsElevated() != source.IsElevated() {
		t.Fatal("browser token must preserve the desktop's elevation")
	}
	user, err := source.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	duplicate, err := token.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if !duplicate.User.Sid.Equals(user.User.Sid) {
		t.Fatal("browser token must preserve the desktop's user")
	}
}
