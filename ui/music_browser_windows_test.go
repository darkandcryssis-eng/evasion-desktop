//go:build windows

package main

import (
	"errors"
	"testing"

	"golang.org/x/sys/windows"
)

func TestLaunchWindowsMusicBrowserForShell(t *testing.T) {
	for _, tc := range []struct {
		name     string
		elevated bool
	}{
		{name: "elevated shell uses a normal launch", elevated: true},
		{name: "unelevated shell uses its own token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			launchErr := errors.New("launch failed")
			err := launchWindowsMusicBrowserForShell(tc.elevated, func() error {
				if !tc.elevated {
					t.Fatal("must not launch with the elevated Evasion token")
				}
				return launchErr
			}, func() error {
				if tc.elevated {
					t.Fatal("must not switch tokens when the shell is already elevated")
				}
				return launchErr
			})
			if !errors.Is(err, launchErr) {
				t.Fatalf("launch error = %v, want %v", err, launchErr)
			}
		})
	}
}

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
