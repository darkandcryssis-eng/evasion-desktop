package main

import (
	"context"
	"net"
	"testing"
)

func TestSelfProbeDialMarksLocalPort(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			_ = c.Close()
		}
	}()
	conn, err := selfProbeDial((&net.Dialer{}).DialContext)(context.Background(), "tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(conn.LocalAddr().(*net.TCPAddr).Port)
	if !selfProbePort(port) {
		t.Fatal("порт проверки не помечен")
	}
	_ = conn.Close()
	if !selfProbePort(port) {
		t.Fatal("порт снят сразу после закрытия: признак зависания приходит позже")
	}
	selfProbePorts.Delete(port)
}
