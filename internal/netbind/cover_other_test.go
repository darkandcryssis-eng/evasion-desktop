//go:build !windows

package netbind

import "testing"

func TestNonWindowsStubs(t *testing.T) {
	if r, err := Detect(); err != nil || r.Tunnel {
		t.Fatalf("%+v %v", r, err)
	}
	if bindControl(1) != nil {
		t.Fatal("привязка вне Windows")
	}
	var r HostRoute
	if r.Add() == nil || r.Delete() == nil {
		t.Fatal("маршруты вне Windows")
	}
}
